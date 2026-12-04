# Potassium.dll Build A vs Build B: full function-delta enumeration (r4-08)

Companion with full per-function lists and 128 B disassembly: `2026-12-01-r4-08-build-delta-full-data.md` (same directory).
Scripts (scratch, not in repo): `C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\r4_08_extract.py`, `r4_08_final.py`, `r4_08_skel.py`, `r4_08_classify.py`. pefile 2024.8.26, capstone 5.0.7. No REA used.

## 1. Inputs (read this session)

| | Build A | Build B |
|---|---|---|
| Path | `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll` | `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\bin\Potassium.dll` |
| File size | 10,548,736 | 10,582,016 (+33,280) |
| sha256 | `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233` (prefix e3a33383 **matches**) | `2f7e7a1ca9642aab078be25a04d93fd527fef2310c8f9417863b88e96d2ac0a5` (prefix 2f7e7a1c **matches**) |
| TimeDateStamp | 1794438009 | 1795045932 |
| ImageBase / EntryPoint RVA | 0x180000000 / 0x3d7190 | 0x180000000 / 0x3ddc40 |
| .pdata EXCEPTION dir size | 133,764 B = **11,147** entries | 134,580 B = **11,215** entries |
| Import dir size | 540 B | 540 B |

Verified: entry counts 11147 / 11215 (+68) match Round-2. Section deltas match Round-2: .text raw +28,160 (0x6E00), .rdata raw +4,608, .pdata raw +512.

## 2. Method (as run)

1. `.pdata` read from the EXCEPTION data directory (RVA/size from the optional header), 12-byte RUNTIME_FUNCTION entries.
2. Each function body = raw .text bytes for [begin,end). Disassembled with capstone (x86-64, detail on).
3. Normalization: RIP-relative displacement bytes zeroed (`disp_offset/disp_size`); `call rel32` and `jmp rel32` immediates zeroed (`imm_offset/imm_size`). **Not masked:** all other immediates, including `add rax, imm32` constants and `mov` immediates.
4. Hash = SHA256 of normalized decoded bytes. Set difference on hashes: new-in-B = B records whose hash is absent from A; dropped-from-A = A records whose hash is absent from B.
5. Size-changed pairs = begin RVA present in both builds and |size delta| > 8. This reproduces Round-2's 220 exactly. Caveat: begin-RVA matching is positional, not identity; see section 9.

## 3. Set-diff counts

| Quantity | This run | Round-2 |
|---|---|---|
| A .pdata records / distinct hashes | 11147 / 10136 | - |
| B .pdata records / distinct hashes | 11215 / 10188 | - |
| new-in-B records / distinct hashes | 1463 / 1434 | 1,432 |
| dropped-from-A records / distinct hashes | 1418 / 1382 | 1,388 |
| size-changed (begin-matched, |d|>8) | 220 | 220 |

**Discrepancy:** new 1,434 distinct vs 1,432; dropped 1,382 distinct vs 1,388. Round-2's normalization is not in the record, so the gap cannot be attributed. The counts here are reproducible from the scripts above.

## 4. Byte reconciliation (Round-4 ask 10)

| | A | B | Delta |
|---|---|---|---|
| .text VirtualSize | 4,103,233 | 4,131,425 | +28,192 |
| .text raw size | 4,103,680 | 4,131,840 | +28,160 |
| sum of .pdata function sizes | 3,869,880 | 3,897,069 | +27,189 |
| .text bytes outside .pdata ranges | 233,353 | 234,356 | +1,003 |

Function-byte delta +27,189 + gap delta +1,003 = +28,192 (= VirtualSize delta).

**Round-2 model falsified.** The assumption was 1,432 new x ~20 B = ~28.6 KB. Measured: new-in-B records total **1,911,015 B** (avg 1306 B, median 377 B). Dropped-from-A total **1,884,331 B**. The two sets are each about 1.9 MB and nearly cancel; the net .text change is about 27 KB. The set-diff is dominated by rewritten bodies, not by added thunks.

## 5. Why the set-diff is inflated: constant-only churn

Skeleton = mnemonic + operand text with every numeric literal replaced by `#`.

- New-in-B records with a skeleton twin among dropped-from-A: **851 / 1463** (same code, different constants or displacements).
- New-in-B records with no skeleton twin (structural change): **612**.
- 30-byte RVA-store thunk family (`sub rsp,28; xor ecx,ecx; call [rip+IAT]; add rax,IMM; mov [rip+G],rax; add rsp,28; ret`): **66 new vs 65 dropped**. Every new thunk has a skeleton twin among dropped thunks, so they differ only in numeric literals (the `add rax, IMM` value and RIP displacements). Example at RVA 0x10a0: A `add rax, 0x1cd77f0`, B `add rax, 0x1bf4f90`. That the constant tracks layout is a hypothesis, not verified.
- Round-2's "top 20 new = 30-byte thunks" matches only when ordering by RVA (first 10 new thunks are 0x10a0, 0x10f0, 0x1120, 0x1140, ...). Ordered by size, the top 50 range from 4,904 B to 248,834 B, so that claim does not hold under size ordering.

Implication: normalizing immediates (or RVA-valued constants) would shrink the new/dropped sets substantially. That re-run is not done here.

## 6. New-in-B classification (1,463 records)

| Class | Count |
|---|---|
| Rust closure constructor | 5 |
| vtable/jmp-indirect thunk | 0 |
| std::function _Do_call (indirect dispatch) | 5 |
| error-path (panic string / ud2) | 0 |
| allocator/deleter candidate (IAT-slot call; names unresolved) | 1 |
| trampoline/stub | 0 |
| RVA-store thunk (call rip-slot + store rip-global) | 66 |
| unknown | 1386 |
| **total** | **1463** |

Classifier rules (applied in order, from decoded bytes only):
- vtable/jmp-indirect thunk: <=2 insns, first is `jmp qword ptr [...]`.
- trampoline/stub: <=2 insns, direct `jmp rel`.
- error-path: any `ud2`, or an operand RIP target whose 96 bytes contain a panic keyword.
- RVA-store thunk: <=48 B, ends `ret`, has `call qword ptr [rip+..]` and `mov [rip+..],reg`.
- allocator/deleter candidate: <=64 B, calls only through `[rip+..]` IAT-style slots. **Names are not resolvable:** the import directory is 540 B and the IAT is XOR-C4 per memory, so alloc vs free cannot be split. This bucket is therefore a lumped IAT-call wrapper, not an allocator/deleter split.
- std::function _Do_call: <=64 B, indirect `call reg` or `call [reg+..]`.
- Rust closure constructor: starts `sub rsp,imm`, <=128 B, has a RIP `lea`.
- unknown: everything else.

**Zero hits:** no `ud2` in either build; no panic/unwrap/out-of-bounds strings in .rdata (case-insensitive string search returns 0 for `panick`, `unwrap`, `out of bounds`, `called `). The error-path class is empty. Vtable thunks: 1 in all of A, 0 new.

## 7. Dropped-from-A classification (1,418 records)

| Class | Count |
|---|---|
| Rust closure constructor | 5 |
| vtable/jmp-indirect thunk | 0 |
| std::function _Do_call (indirect dispatch) | 4 |
| error-path (panic string / ud2) | 0 |
| allocator/deleter candidate (IAT-slot call; names unresolved) | 0 |
| trampoline/stub | 0 |
| RVA-store thunk (call rip-slot + store rip-global) | 65 |
| unknown | 1344 |
| **total** | **1418** |

## 8. Top 50 largest new-in-B functions by size

128 B disassembly for each is in the companion file. Column `RVA` is the begin RVA.

| # | RVA | Size | Insns | Class |
|---|---|---|---|---|
| 1 | 0x19ec0 | 248,834 | 38,090 | unknown |
| 2 | 0x78c20 | 92,247 | 15,020 | unknown |
| 3 | 0x20ca70 | 60,571 | 15,048 | unknown |
| 4 | 0x200a70 | 37,859 | 10,116 | unknown |
| 5 | 0x6f750 | 34,260 | 5,303 | unknown |
| 6 | 0x19a0 | 27,551 | 4,073 | unknown |
| 7 | 0x107730 | 23,851 | 4,029 | unknown |
| 8 | 0x2becb0 | 16,317 | 2,896 | unknown |
| 9 | 0x1646b0 | 16,315 | 2,861 | unknown |
| 10 | 0xec4f0 | 13,839 | 3,318 | unknown |
| 11 | 0x27cf90 | 13,331 | 3,499 | unknown |
| 12 | 0x242c50 | 11,829 | 2,076 | unknown |
| 13 | 0xa5540 | 11,725 | 2,561 | unknown |
| 14 | 0x23ffb0 | 11,314 | 2,021 | unknown |
| 15 | 0x13e2e0 | 9,999 | 1,914 | unknown |
| 16 | 0x5bfc0 | 9,887 | 1,807 | unknown |
| 17 | 0x1fe4c0 | 9,472 | 2,546 | unknown |
| 18 | 0x21c900 | 9,290 | 2,438 | unknown |
| 19 | 0x56ad0 | 8,553 | 1,359 | unknown |
| 20 | 0x1fc360 | 8,538 | 1,874 | unknown |
| 21 | 0x13b300 | 8,173 | 1,546 | unknown |
| 22 | 0xf1114 | 8,122 | 1,750 | unknown |
| 23 | 0x2bc930 | 7,946 | 1,731 | unknown |
| 24 | 0x645c0 | 7,692 | 1,415 | unknown |
| 25 | 0x2865b0 | 7,357 | 1,501 | unknown |
| 26 | 0x8f4d0 | 7,114 | 966 | unknown |
| 27 | 0x8540 | 6,720 | 920 | unknown |
| 28 | 0x1edef0 | 6,674 | 1,693 | unknown |
| 29 | 0x149370 | 6,659 | 1,336 | unknown |
| 30 | 0xba3c0 | 6,568 | 1,375 | unknown |
| 31 | 0x170030 | 6,566 | 1,455 | unknown |
| 32 | 0x101890 | 6,470 | 1,381 | unknown |
| 33 | 0x3d7180 | 6,292 | 1,594 | unknown |
| 34 | 0x2bb080 | 6,251 | 1,156 | unknown |
| 35 | 0x363e3a | 6,202 | 1,519 | unknown |
| 36 | 0x133870 | 6,040 | 1,287 | unknown |
| 37 | 0x3bd8a0 | 5,991 | 1,377 | unknown |
| 38 | 0x1522d0 | 5,945 | 1,216 | unknown |
| 39 | 0x22c4f0 | 5,803 | 1,420 | unknown |
| 40 | 0x24f080 | 5,745 | 1,238 | unknown |
| 41 | 0x3071e0 | 5,720 | 1,348 | unknown |
| 42 | 0x68380 | 5,719 | 1,202 | unknown |
| 43 | 0x2a1c20 | 5,687 | 927 | unknown |
| 44 | 0x1417c0 | 5,583 | 1,029 | unknown |
| 45 | 0x1a6d40 | 5,448 | 1,419 | unknown |
| 46 | 0x276f90 | 5,429 | 1,175 | unknown |
| 47 | 0x175e00 | 5,176 | 1,162 | unknown |
| 48 | 0x2c74b0 | 4,923 | 955 | unknown |
| 49 | 0x150390 | 4,920 | 1,067 | unknown |
| 50 | 0x235cf0 | 4,904 | 1,070 | unknown |

## 9. Size-changed procedures: all 220 (begin RVA matched, |delta| > 8)

Begin RVA is identical in A and B. These pairs are positional, not identity-verified. Example: RVA 0x19ec0 is 119 B in A and 248,834 B in B (38,090 insns, one `ret`). Treat large deltas as candidate layout coincidences until checked. Sorted by |delta| desc.

| # | RVA | Size A | Size B | Delta | Same hash | Class A | Class B |
|---|---|---|---|---|---|---|---|
| 1 | 0x19ec0 | 119 | 248,834 | +248,715 | no | Rust closure constructor | unknown |
| 2 | 0x125460 | 6,933 | 359 | -6,574 | no | unknown | unknown |
| 3 | 0x3071e0 | 30 | 5,720 | +5,690 | no | unknown | unknown |
| 4 | 0x2ed100 | 171 | 5,730 | +5,559 | no | unknown | unknown |
| 5 | 0xd9bb0 | 4,733 | 145 | -4,588 | no | unknown | unknown |
| 6 | 0x2ef4b0 | 48 | 4,172 | +4,124 | no | std::function _Do_call (indirect dispatch) | unknown |
| 7 | 0x2658f0 | 4,053 | 369 | -3,684 | no | unknown | unknown |
| 8 | 0x12b9a0 | 363 | 3,568 | +3,205 | no | unknown | unknown |
| 9 | 0x2842b0 | 100 | 2,346 | +2,246 | no | unknown | unknown |
| 10 | 0x2f30a0 | 2,230 | 50 | -2,180 | no | unknown | std::function _Do_call (indirect dispatch) |
| 11 | 0x3c0110 | 87 | 1,878 | +1,791 | no | unknown | unknown |
| 12 | 0x294410 | 2,408 | 653 | -1,755 | no | unknown | unknown |
| 13 | 0x11ce60 | 1,710 | 80 | -1,630 | no | unknown | unknown |
| 14 | 0x35a640 | 1,509 | 22 | -1,487 | no | unknown | unknown |
| 15 | 0x23aba0 | 233 | 1,488 | +1,255 | no | unknown | unknown |
| 16 | 0x1faaf0 | 1,320 | 75 | -1,245 | no | unknown | Rust closure constructor |
| 17 | 0x322ce0 | 1,288 | 54 | -1,234 | no | unknown | unknown |
| 18 | 0xfe5a0 | 1,197 | 164 | -1,033 | no | unknown | unknown |
| 19 | 0x17ad70 | 3,520 | 2,528 | -992 | no | unknown | unknown |
| 20 | 0x2e3ac0 | 180 | 1,098 | +918 | no | unknown | unknown |
| 21 | 0x1c9df0 | 939 | 97 | -842 | no | unknown | unknown |
| 22 | 0x359890 | 876 | 53 | -823 | no | unknown | unknown |
| 23 | 0x248a80 | 32 | 843 | +811 | no | std::function _Do_call (indirect dispatch) | unknown |
| 24 | 0x233940 | 874 | 64 | -810 | no | unknown | unknown |
| 25 | 0x33a260 | 873 | 100 | -773 | no | unknown | unknown |
| 26 | 0x3dcb70 | 38 | 803 | +765 | no | unknown | unknown |
| 27 | 0x94830 | 146 | 888 | +742 | no | unknown | unknown |
| 28 | 0x182330 | 61 | 800 | +739 | no | unknown | unknown |
| 29 | 0x2753e0 | 787 | 120 | -667 | no | unknown | unknown |
| 30 | 0x118230 | 454 | 1,063 | +609 | no | unknown | unknown |
| 31 | 0xcb700 | 1,129 | 550 | -579 | no | unknown | unknown |
| 32 | 0x3215a0 | 665 | 102 | -563 | no | unknown | unknown |
| 33 | 0x1f23b0 | 628 | 66 | -562 | no | unknown | unknown |
| 34 | 0x325240 | 587 | 28 | -559 | no | unknown | unknown |
| 35 | 0x308db0 | 607 | 53 | -554 | no | unknown | unknown |
| 36 | 0x30f860 | 68 | 607 | +539 | no | unknown | unknown |
| 37 | 0x30d1f0 | 1,072 | 534 | -538 | no | unknown | unknown |
| 38 | 0x2d67a0 | 161 | 687 | +526 | no | unknown | unknown |
| 39 | 0x11d5d0 | 68 | 585 | +517 | no | unknown | unknown |
| 40 | 0x9cc60 | 533 | 25 | -508 | no | unknown | allocator/deleter candidate (IAT-slot call; names unresolved) |
| 41 | 0x2f1af0 | 544 | 50 | -494 | no | unknown | unknown |
| 42 | 0x1173b0 | 596 | 106 | -490 | no | unknown | unknown |
| 43 | 0x336cb0 | 667 | 181 | -486 | no | unknown | unknown |
| 44 | 0x1249a0 | 530 | 1,014 | +484 | no | unknown | unknown |
| 45 | 0x34dad0 | 200 | 667 | +467 | no | unknown | unknown |
| 46 | 0x311a50 | 605 | 163 | -442 | no | unknown | unknown |
| 47 | 0x15e500 | 77 | 513 | +436 | no | unknown | unknown |
| 48 | 0x2f9960 | 51 | 484 | +433 | no | unknown | unknown |
| 49 | 0x129bc0 | 438 | 21 | -417 | no | unknown | unknown |
| 50 | 0x24e5b0 | 1,170 | 1,574 | +404 | no | unknown | unknown |
| 51 | 0x345510 | 442 | 53 | -389 | no | unknown | allocator/deleter candidate (IAT-slot call; names unresolved) |
| 52 | 0x124ef0 | 823 | 436 | -387 | no | unknown | unknown |
| 53 | 0x357d00 | 1,148 | 762 | -386 | no | unknown | unknown |
| 54 | 0x19ec10 | 10 | 393 | +383 | no | unknown | unknown |
| 55 | 0x382e80 | 593 | 210 | -383 | no | unknown | unknown |
| 56 | 0x18d820 | 50 | 421 | +371 | no | std::function _Do_call (indirect dispatch) | unknown |
| 57 | 0x2f2c20 | 648 | 281 | -367 | no | unknown | unknown |
| 58 | 0x19f140 | 305 | 666 | +361 | no | unknown | unknown |
| 59 | 0x32fd20 | 408 | 53 | -355 | no | unknown | unknown |
| 60 | 0xc0e20 | 17 | 364 | +347 | no | unknown | unknown |
| 61 | 0x1f5e30 | 404 | 57 | -347 | no | unknown | Rust closure constructor |
| 62 | 0x39d0c0 | 532 | 185 | -347 | no | unknown | unknown |
| 63 | 0x1288d0 | 23 | 361 | +338 | no | unknown | unknown |
| 64 | 0x1592bc | 345 | 12 | -333 | no | unknown | unknown |
| 65 | 0x18c090 | 333 | 6 | -327 | no | unknown | unknown |
| 66 | 0x3220c0 | 111 | 437 | +326 | no | unknown | unknown |
| 67 | 0x12d040 | 70 | 393 | +323 | no | unknown | unknown |
| 68 | 0x2f2250 | 115 | 436 | +321 | no | unknown | unknown |
| 69 | 0x209ec0 | 52 | 360 | +308 | no | unknown | unknown |
| 70 | 0x387330 | 88 | 378 | +290 | no | unknown | unknown |
| 71 | 0x2d6bd0 | 358 | 76 | -282 | no | unknown | Rust closure constructor |
| 72 | 0x2f2a30 | 481 | 205 | -276 | no | unknown | unknown |
| 73 | 0x2d1230 | 143 | 414 | +271 | no | unknown | unknown |
| 74 | 0x32a940 | 328 | 59 | -269 | no | unknown | unknown |
| 75 | 0x169d30 | 170 | 438 | +268 | no | unknown | unknown |
| 76 | 0x3871d0 | 276 | 9 | -267 | no | unknown | unknown |
| 77 | 0x190270 | 161 | 414 | +253 | no | unknown | unknown |
| 78 | 0x31b150 | 289 | 36 | -253 | no | unknown | unknown |
| 79 | 0x337ba0 | 318 | 68 | -250 | no | unknown | unknown |
| 80 | 0x2ea8b0 | 184 | 430 | +246 | no | unknown | unknown |
| 81 | 0x36dc40 | 672 | 428 | -244 | no | unknown | unknown |
| 82 | 0x11630c | 244 | 11 | -233 | no | unknown | unknown |
| 83 | 0xab590 | 261 | 30 | -231 | no | unknown | unknown |
| 84 | 0x12ee00 | 306 | 82 | -224 | no | unknown | unknown |
| 85 | 0x181e10 | 56 | 280 | +224 | no | unknown | unknown |
| 86 | 0x19fef0 | 364 | 140 | -224 | no | unknown | unknown |
| 87 | 0x120440 | 380 | 162 | -218 | no | unknown | unknown |
| 88 | 0x15b420 | 360 | 146 | -214 | no | unknown | unknown |
| 89 | 0x377530 | 29 | 227 | +198 | no | unknown | unknown |
| 90 | 0x2f54d0 | 483 | 286 | -197 | no | unknown | unknown |
| 91 | 0x355db0 | 205 | 397 | +192 | no | unknown | unknown |
| 92 | 0x12d1d0 | 39 | 230 | +191 | no | std::function _Do_call (indirect dispatch) | unknown |
| 93 | 0x18cbe0 | 77 | 264 | +187 | no | unknown | unknown |
| 94 | 0x156b30 | 21 | 206 | +185 | no | unknown | unknown |
| 95 | 0x321490 | 261 | 76 | -185 | no | unknown | unknown |
| 96 | 0x2d7030 | 373 | 194 | -179 | no | unknown | unknown |
| 97 | 0x194530 | 237 | 409 | +172 | no | unknown | unknown |
| 98 | 0x3417f0 | 230 | 61 | -169 | no | unknown | unknown |
| 99 | 0x35be40 | 116 | 282 | +166 | no | unknown | unknown |
| 100 | 0x37df00 | 49 | 214 | +165 | no | unknown | unknown |
| 101 | 0xccb0 | 377 | 536 | +159 | no | unknown | unknown |
| 102 | 0x18bbe0 | 182 | 25 | -157 | no | unknown | unknown |
| 103 | 0x1a55f0 | 159 | 315 | +156 | no | unknown | unknown |
| 104 | 0x39ff90 | 272 | 116 | -156 | no | unknown | unknown |
| 105 | 0x31fa40 | 71 | 223 | +152 | no | Rust closure constructor | unknown |
| 106 | 0xa02f0 | 34 | 180 | +146 | no | std::function _Do_call (indirect dispatch) | unknown |
| 107 | 0x2978d0 | 14 | 160 | +146 | no | unknown | unknown |
| 108 | 0x358fe0 | 163 | 19 | -144 | no | unknown | unknown |
| 109 | 0x30c4d0 | 41 | 184 | +143 | no | unknown | unknown |
| 110 | 0x3839e0 | 201 | 58 | -143 | no | unknown | unknown |
| 111 | 0xc66b0 | 56 | 198 | +142 | no | unknown | unknown |
| 112 | 0x192fc0 | 298 | 165 | -133 | no | unknown | unknown |
| 113 | 0x1952c0 | 688 | 555 | -133 | no | unknown | unknown |
| 114 | 0x180c40 | 177 | 45 | -132 | no | unknown | unknown |
| 115 | 0x11ab40 | 156 | 25 | -131 | no | unknown | std::function _Do_call (indirect dispatch) |
| 116 | 0x353050 | 277 | 146 | -131 | no | unknown | unknown |
| 117 | 0x319250 | 148 | 21 | -127 | no | unknown | unknown |
| 118 | 0x39cd40 | 168 | 45 | -123 | no | unknown | unknown |
| 119 | 0x3d4650 | 186 | 63 | -123 | no | unknown | unknown |
| 120 | 0x2fb8a0 | 321 | 443 | +122 | no | unknown | unknown |
| 121 | 0x3577b0 | 216 | 333 | +117 | no | unknown | unknown |
| 122 | 0x12d00 | 145 | 30 | -115 | no | unknown | RVA-store thunk (call rip-slot + store rip-global) |
| 123 | 0x367b60 | 117 | 232 | +115 | no | unknown | unknown |
| 124 | 0x155a20 | 122 | 234 | +112 | no | unknown | unknown |
| 125 | 0x3dc4e0 | 38 | 149 | +111 | no | unknown | unknown |
| 126 | 0x192df0 | 222 | 112 | -110 | no | unknown | unknown |
| 127 | 0x2ea170 | 118 | 227 | +109 | no | unknown | unknown |
| 128 | 0x190ed0 | 91 | 199 | +108 | no | unknown | unknown |
| 129 | 0x98b70 | 189 | 84 | -105 | no | unknown | unknown |
| 130 | 0x2d08a0 | 214 | 316 | +102 | no | unknown | unknown |
| 131 | 0x313260 | 158 | 56 | -102 | no | unknown | allocator/deleter candidate (IAT-slot call; names unresolved) |
| 132 | 0x1f9690 | 19 | 119 | +100 | no | unknown | unknown |
| 133 | 0x2ecb70 | 62 | 159 | +97 | no | std::function _Do_call (indirect dispatch) | unknown |
| 134 | 0x1f5270 | 94 | 188 | +94 | no | unknown | unknown |
| 135 | 0xc2400 | 149 | 56 | -93 | no | unknown | unknown |
| 136 | 0x115f90 | 106 | 13 | -93 | no | unknown | unknown |
| 137 | 0x1df5f0 | 8 | 99 | +91 | no | unknown | unknown |
| 138 | 0x12e620 | 160 | 70 | -90 | no | unknown | unknown |
| 139 | 0x232a80 | 140 | 228 | +88 | no | unknown | unknown |
| 140 | 0x2d5f20 | 17 | 105 | +88 | no | Rust closure constructor | Rust closure constructor |
| 141 | 0x15b1d0 | 106 | 20 | -86 | no | unknown | unknown |
| 142 | 0x1847a0 | 31 | 117 | +86 | no | unknown | unknown |
| 143 | 0x3de230 | 27 | 113 | +86 | no | unknown | unknown |
| 144 | 0x12cfb0 | 58 | 143 | +85 | no | std::function _Do_call (indirect dispatch) | unknown |
| 145 | 0x969d0 | 38 | 121 | +83 | no | unknown | unknown |
| 146 | 0x193690 | 225 | 305 | +80 | no | unknown | unknown |
| 147 | 0x3deaa0 | 27 | 107 | +80 | no | unknown | unknown |
| 148 | 0xc2390 | 25 | 104 | +79 | no | unknown | unknown |
| 149 | 0x1200a0 | 176 | 97 | -79 | no | unknown | unknown |
| 150 | 0x12cf30 | 39 | 118 | +79 | no | std::function _Do_call (indirect dispatch) | unknown |
| 151 | 0x2fd0c0 | 110 | 32 | -78 | no | unknown | unknown |
| 152 | 0x319620 | 144 | 66 | -78 | no | unknown | unknown |
| 153 | 0x957a0 | 25 | 101 | +76 | no | allocator/deleter candidate (IAT-slot call; names unresolved) | unknown |
| 154 | 0x2d37c0 | 128 | 52 | -76 | no | unknown | unknown |
| 155 | 0x28b390 | 322 | 397 | +75 | no | unknown | unknown |
| 156 | 0x33e510 | 376 | 301 | -75 | no | unknown | unknown |
| 157 | 0x18fdd0 | 27 | 101 | +74 | no | unknown | unknown |
| 158 | 0x18b53f | 183 | 110 | -73 | no | unknown | unknown |
| 159 | 0x34cf80 | 100 | 29 | -71 | no | unknown | unknown |
| 160 | 0x11d980 | 43 | 111 | +68 | no | unknown | unknown |
| 161 | 0xc800 | 369 | 435 | +66 | no | unknown | unknown |
| 162 | 0x2d3740 | 115 | 52 | -63 | no | Rust closure constructor | unknown |
| 163 | 0x190210 | 82 | 20 | -62 | no | unknown | unknown |
| 164 | 0x19e240 | 129 | 67 | -62 | no | unknown | unknown |
| 165 | 0x1f49c0 | 151 | 212 | +61 | no | unknown | unknown |
| 166 | 0xd260 | 377 | 435 | +58 | no | unknown | unknown |
| 167 | 0x33b600 | 73 | 15 | -58 | no | unknown | unknown |
| 168 | 0x368752 | 93 | 150 | +57 | no | unknown | unknown |
| 169 | 0xa2c50 | 257 | 313 | +56 | no | unknown | unknown |
| 170 | 0x118090 | 123 | 67 | -56 | no | unknown | unknown |
| 171 | 0x33b230 | 30 | 86 | +56 | no | unknown | unknown |
| 172 | 0x319070 | 85 | 140 | +55 | no | unknown | unknown |
| 173 | 0x2ea570 | 126 | 180 | +54 | no | unknown | unknown |
| 174 | 0x2f0560 | 136 | 82 | -54 | no | unknown | unknown |
| 175 | 0x22543e | 61 | 8 | -53 | no | unknown | unknown |
| 176 | 0x96370 | 146 | 95 | -51 | no | unknown | unknown |
| 177 | 0x352600 | 63 | 114 | +51 | no | unknown | unknown |
| 178 | 0xc31f0 | 64 | 16 | -48 | no | unknown | unknown |
| 179 | 0x3133f0 | 83 | 130 | +47 | no | unknown | unknown |
| 180 | 0x955a0 | 97 | 141 | +44 | no | unknown | unknown |
| 181 | 0x30fce0 | 97 | 56 | -41 | no | unknown | unknown |
| 182 | 0x2ebd40 | 31 | 69 | +38 | no | std::function _Do_call (indirect dispatch) | unknown |
| 183 | 0x2fcd70 | 106 | 68 | -38 | no | Rust closure constructor | unknown |
| 184 | 0x321940 | 55 | 91 | +36 | no | unknown | unknown |
| 185 | 0xc37c0 | 183 | 149 | -34 | no | unknown | unknown |
| 186 | 0xff2d0 | 194 | 161 | -33 | no | unknown | unknown |
| 187 | 0xadb00 | 32 | 63 | +31 | no | unknown | unknown |
| 188 | 0x2cbd30 | 92 | 61 | -31 | no | unknown | unknown |
| 189 | 0x2d6e80 | 126 | 95 | -31 | no | unknown | unknown |
| 190 | 0x2d78b0 | 139 | 108 | -31 | no | unknown | Rust closure constructor |
| 191 | 0x21f4a0 | 162 | 132 | -30 | no | unknown | unknown |
| 192 | 0x10e1a0 | 18 | 47 | +29 | no | allocator/deleter candidate (IAT-slot call; names unresolved) | std::function _Do_call (indirect dispatch) |
| 193 | 0xc29b0 | 44 | 72 | +28 | no | std::function _Do_call (indirect dispatch) | unknown |
| 194 | 0x3508f0 | 38 | 66 | +28 | no | unknown | unknown |
| 195 | 0x12de80 | 36 | 63 | +27 | no | std::function _Do_call (indirect dispatch) | std::function _Do_call (indirect dispatch) |
| 196 | 0x182870 | 66 | 40 | -26 | no | unknown | unknown |
| 197 | 0x119d30 | 47 | 22 | -25 | no | unknown | allocator/deleter candidate (IAT-slot call; names unresolved) |
| 198 | 0x1f8a50 | 33 | 58 | +25 | no | unknown | allocator/deleter candidate (IAT-slot call; names unresolved) |
| 199 | 0x37e4a5 | 24 | 49 | +25 | no | unknown | unknown |
| 200 | 0x3d4c10 | 134 | 159 | +25 | no | unknown | unknown |
| 201 | 0x1f88c0 | 58 | 34 | -24 | no | Rust closure constructor | allocator/deleter candidate (IAT-slot call; names unresolved) |
| 202 | 0x160e80 | 33 | 55 | +22 | no | unknown | unknown |
| 203 | 0x1f9a00 | 36 | 58 | +22 | no | std::function _Do_call (indirect dispatch) | Rust closure constructor |
| 204 | 0x1fa2a0 | 77 | 55 | -22 | no | unknown | unknown |
| 205 | 0x3037f0 | 14 | 36 | +22 | no | unknown | unknown |
| 206 | 0xac780 | 94 | 110 | +16 | no | unknown | unknown |
| 207 | 0x3e0120 | 45 | 29 | -16 | no | unknown | unknown |
| 208 | 0x98d10 | 39 | 24 | -15 | no | Rust closure constructor | unknown |
| 209 | 0xfc380 | 92 | 78 | -14 | no | unknown | unknown |
| 210 | 0x3e4080 | 43 | 29 | -14 | no | unknown | unknown |
| 211 | 0x3ea210 | 32 | 45 | +13 | no | Rust closure constructor | unknown |
| 212 | 0x1563a0 | 6 | 18 | +12 | no | unknown | unknown |
| 213 | 0x169740 | 98 | 86 | -12 | no | unknown | unknown |
| 214 | 0x24e010 | 1,438 | 1,426 | -12 | no | unknown | unknown |
| 215 | 0x327c50 | 45 | 34 | -11 | no | unknown | unknown |
| 216 | 0x3e5828 | 38 | 27 | -11 | no | unknown | unknown |
| 217 | 0x2ebd20 | 31 | 21 | -10 | no | std::function _Do_call (indirect dispatch) | unknown |
| 218 | 0x11c790 | 105 | 114 | +9 | no | unknown | unknown |
| 219 | 0x2fcd40 | 36 | 45 | +9 | no | unknown | std::function _Do_call (indirect dispatch) |
| 220 | 0x327c80 | 55 | 46 | -9 | no | unknown | unknown |

Summary: begin RVA common to both = 299. Of those, same normalized hash = 16, same size = 58.

## 10. Top 20 size-change diffs (by |delta|): what was added

Before/after 128 B disassembly is in the companion file. Mnemonic-level diff via SequenceMatcher over mnemonic streams; `+` = added in B, `-` = removed from A.

| # | RVA | A size | B size | Delta | Calls A->B | Added in B (top mnemonics) | Removed from A |
|---|---|---|---|---|---|---|---|
| 1 | 0x19ec0 | 119 | 248,834 | +248,715 | 2->740 | movx17139, movdqax4805, movdqux2475, leax2195, movabsx1820 | xorpsx1, movdqax1 |
| 2 | 0x125460 | 6,933 | 359 | -6,574 | 256->9 | movx25, jex7, leax7, testx6, cmpx6 | movx491, leax323, callx251, nopx98, cmpx65 |
| 3 | 0x3071e0 | 30 | 5,720 | +5,690 | 0->17 | movx516, addx146, popx143, retx141, xorx140 | pushx1 |
| 4 | 0x2ed100 | 171 | 5,730 | +5,559 | 5->0 | movx478, addx376, xorx311, orx180, shrx140 | leax9, callx5, xorx2, movx2, testx1 |
| 5 | 0xd9bb0 | 4,733 | 145 | -4,588 | 14->3 | movapsx3, addx2, popx2, comissx1, jbex1 | movx212, movssx105, cmpx65, jex54, movapsx52 |
| 6 | 0x2ef4b0 | 48 | 4,172 | +4,124 | 1->0 | movx444, xorx207, rorx160, addx154, leax38 | subx1, callx1 |
| 7 | 0x2658f0 | 4,053 | 369 | -3,684 | 96->9 | movx17, callx6, movupsx5, movssx5, xorpsx4 | movx262, leax120, callx93, cmpx74, nopx42 |
| 8 | 0x12b9a0 | 363 | 3,568 | +3,205 | 13->67 | movx266, leax79, callx60, cmpx59, movzxx39 | movx9, callx6, int3x3, cmpx3, jex2 |
| 9 | 0x2842b0 | 100 | 2,346 | +2,246 | 4->17 | movx198, testx49, addx44, jex42, leax37 | movx2, cmpx1, cmovax1 |
| 10 | 0x2f30a0 | 2,230 | 50 | -2,180 | 4->1 | movx1 | movx131, xorx107, shrx50, andx48, addx40 |
| 11 | 0x3c0110 | 87 | 1,878 | +1,791 | 1->36 | movx194, leax39, callx35, addx25, testx19 | movx1 |
| 12 | 0x294410 | 2,408 | 653 | -1,755 | 45->9 | movx31, cmpx11, leax7, callx7, addx4 | movx134, leax57, callx43, cmpx40, jex24 |
| 13 | 0x11ce60 | 1,710 | 80 | -1,630 | 22->0 | subx2, jbex2, movx1, cmpx1 | movx138, cmpx41, jex40, testx34, callx22 |
| 14 | 0x35a640 | 1,509 | 22 | -1,487 | 33->0 | pushx1, subx1, cmpx1 | movx133, leax63, callx33, testx24, jnex20 |
| 15 | 0x23aba0 | 233 | 1,488 | +1,255 | 3->35 | movx127, callx33, cmpx27, leax17, movabsx14 | popx5, cmpx4, jaex2, jex2, leax2 |
| 16 | 0x1faaf0 | 1,320 | 75 | -1,245 | 27->3 | testx1, jex1, cmpx1, jnex1, addx1 | movx143, callx24, leax20, movabsx15, xorpsx13 |
| 17 | 0x322ce0 | 1,288 | 54 | -1,234 | 30->0 | movx1 | movx115, callx30, leax29, testx19, jnex19 |
| 18 | 0xfe5a0 | 1,197 | 164 | -1,033 | 19->2 | popx9, movx4, cmpx3, addx3, retx3 | movx115, leax29, cmpx27, callx17, jex12 |
| 19 | 0x17ad70 | 3,520 | 2,528 | -992 | 35->29 | popx7, orx2, movx2, shlx1, jmpx1 | movx93, movabsx27, leax15, movdqax14, callx7 |
| 20 | 0x2e3ac0 | 180 | 1,098 | +918 | 3->0 | movx92, cmpx44, adcx42, leax32, mulx28 | jnex4, testx3, callx3, jex2, addx2 |

Reading: of the top 20, 9 grow and 11 shrink in B. Several pairs are not the same function at both ends (e.g. #3 30 B -> 5,720 B, #5 4,733 B -> 145 B, with 0 calls in A and 17 in B for #3). Read "what was added" as "what the B body at this RVA contains that the A body at this RVA does not", not as a code change to one function. Before/after disassembly per pair is in the companion file.

## 11. .rdata strings (ASCII runs >= 6 B)

Runs found: A 231, B 221, common 220, new in B 1, dropped from A 11. Only ~230 plaintext runs exist per build, so the string corpus is mostly non-plaintext (encoded or stored elsewhere; not verified). The diff is tiny.

New in B (all):

- RVA 0x40ae40: `$%&' !"#,-./()*+45670123<=>?89:;tv`

Dropped from A (all):

- RVA 0x3ff208: `;;;;;;;;D3`
- RVA 0x489f26: `4D4B4I4R4d4i4u4`
- RVA 0x489f3c: `4$4,4(4:5`
- RVA 0x489f52: `5G5C5w5`
- RVA 0x489f60: `5/5<586`
- RVA 0x489f9a: `4D4A4I4R4d4h4u4`
- RVA 0x489fb0: `4$4#4/4:5`
- RVA 0x489fc6: `5G5C5v5`
- RVA 0x48b634: `O(MM9M`
- RVA 0x48d075: `:$G~GG~`
- RVA 0x48dbe3: `DDDDDDDD>`

## 12. Anomalies and open items

- Short decodes: A 138 functions (missing 13,075 B), B 132 functions (missing 12,117 B). Their hashes cover only decoded bytes. Full list in companion.
- Large B functions (>20 KB, all exactly one `ret`, zero `int3`): RVA 0x19a0 27,551 B / 4,073 insns; RVA 0x19ec0 248,834 B / 38,090 insns; RVA 0x6f750 34,260 B / 5,303 insns; RVA 0x78c20 92,247 B / 15,020 insns; RVA 0x107730 23,851 B / 4,029 insns; RVA 0x200a70 37,859 B / 10,116 insns; RVA 0x20ca70 60,571 B / 15,048 insns. Not verified as real functions versus pdata ranges spanning data or merged code.
- The 248,834 B function at RVA 0x19ec0 in B sits where A has a 119 B function (see section 9). Unresolved.
- Constant churn (section 5) means the next step should be: re-hash with immediates masked, then rerun this table. That rerun is not done in this report.
- Not done: REA was not used (per request). No functions were labelled by name.

