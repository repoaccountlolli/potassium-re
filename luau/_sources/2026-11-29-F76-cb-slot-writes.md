# F76 — cb-slot writes catalog

**Binary:** `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll` (SHA256 `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233`).

**Scope:** every 7-byte `mov [rdi+disp32], rax` (opcode `48 89 87 ?? ?? ?? ??`) in the whole file with disp32 ∈ [0x600..0x800]. 21 hits. All byte-cited from REA `read_bytes` + raw file scan this session.

## 1. Pattern-scan result

Total `48 89 87 ??` hits in file: **217**.
Hits with disp32 in [0x600..0x800]: **21**.

Histogram (disp32 → count):
| disp | count | known Luau cb role |
|---|---|---|
| 0x668 | 1 | — |
| 0x6B8 | 2 | **cb.userthread** |
| 0x6D0 | 1 | — |
| 0x6E8 | 1 | — |
| 0x6F8 | 1 | **cb.preresume** |
| 0x700 | 1 | gS data slot adjacent to cb.preresume |
| 0x710 | 2 | gS option-table base |
| 0x718 | 1 | option-table sibling |
| 0x738 | 4 | co.status? / resource ptr (ambiguous) |
| 0x7B8 | 1 | — |
| 0x7C0 | 1 | — |
| 0x7C8 | 1 | — |
| 0x7D0 | 1 | — |
| 0x7E0 | 3 | — |

Luau cb.interrupt (`+0x6A8`) **does not match this pattern** — Potassium installs interrupt via `48 C7 87 A8 06 00 00 imm32` (store-imm32) at 0x18034C2E6 and `48 89 9F A8 06 00 00` (store-rbx) at 0x18034C3C7. Noted separately below.

## 2. Full hit table

| # | VA | file off | disp | containing proc | classification |
|---|---|---|---|---|---|
| 1 | 0x180121FCF | 0x1213CF | 0x6D0 | FUN_180121E30 | **foreign** — C++ ctor-shape SSE zero-init block on struct |
| 2 | 0x1802FF36C | 0x2FE76C | 0x7D0 | FUN_1802FF140 | **foreign cluster** — part of 4-slot config block (0x7B8/7C0/7C8/7D0) |
| 3 | 0x1802FFC36 | 0x2FF036 | 0x7B8 | FUN_1802FF140 | **foreign cluster** |
| 4 | 0x1802FFC4F | 0x2FF04F | 0x7C0 | FUN_1802FF140 | **foreign cluster** |
| 5 | 0x1802FFC68 | 0x2FF068 | 0x7C8 | FUN_1802FF140 | **foreign cluster** |
| 6 | 0x18030692D | 0x305D2D | 0x7E0 | FUN_180306740 | **foreign** — cfg option write at +0x7E0 |
| 7 | 0x180306F5E | 0x30635E | 0x7E0 | FUN_180306EE0 | **foreign** — same shape |
| 8 | 0x180307280 | 0x306680 | 0x7E0 | FUN_1803071E0 | **foreign** — same shape |
| 9 | 0x18033C59B | 0x33B99B | 0x668 | FUN_18033C550 | **foreign** — `calloc(1, 0x168)` → `[rdi+0x668]` (subobject alloc) |
| 10 | **0x1803423D0** | **0x3417D0** | **0x6F8** | **FUN_180342380** | **AMBIGUOUS — cb.preresume install OR libcurl handle init** (Fork D vs F10 conflict; F21 pending) |
| 11 | 0x1803423EF | 0x3417EF | 0x700 | FUN_180342380 | **adjacent** to #10: data-ptr install into slot right after cb.preresume |
| 12 | 0x180344F19 | 0x344319 | 0x710 | FUN_180344EC0 | **libcurl duphandle** — src `[rbx+0x7D8]` → IAT clone → dest `[rdi+0x710]` |
| 13 | 0x180344F37 | 0x344337 | 0x718 | FUN_180344EC0 | **libcurl duphandle** — src `[rbx+0x7E0]` → IAT clone → dest `[rdi+0x718]` |
| 14 | 0x180344F52 | 0x344352 | 0x710 | FUN_180344EC0 | **libcurl duphandle error path** — NULL-reset `[rdi+0x710]` after second alloc failed |
| 15 | 0x180346A48 | 0x345E48 | 0x738 | FUN_180346930 | **resource storage** — IAT call → store to `[rdi+0x738]` (allocate-and-stash pattern) |
| 16 | 0x180346BC1 | 0x345FC1 | 0x738 | FUN_180346930 | **resource storage** — same shape |
| 17 | 0x180346CB9 | 0x3460B9 | 0x738 | FUN_180346930 | **resource storage** — same shape |
| 18 | **0x18034C2DF** | **0x34B6DF** | **0x6B8** | **not_in_procedure** (gap in FUN_18034BB50) | **AMBIGUOUS — cb.userthread install OR libcurl handle setter** (Fork D vs F10) |
| 19 | **0x18034C3C0** | **0x34B7C0** | **0x6B8** | **not_in_procedure** (sibling branch in FUN_18034BB50) | **NEW SITE Fork D missed** — parallel install branch |
| 20 | 0x1803AE285 | 0x3AD685 | 0x6E8 | FUN_1803ADF90 | **foreign** — zero-init block (`movups [rdi+0x6D8], xmm0; mov [rdi+0x6E8], 0`) |
| 21 | 0x1803B09B4 | 0x3AFDB4 | 0x738 | FUN_1803B06A0 | **resource storage** — pairs with `[rdi+0x740]` write before; alloc → store |

## 3. Decoded windows (byte-cited)

### 3.1 Site #10–#11 — preresume installer body (FUN_180342380)

Bytes @ 0x1803423C0 (80 B, evidence `ev_93ee832136b9...`):
```
0x1803423C5: 48 C7 87 A0 06 00 00 C0 D4 01 00   mov qword [rdi+0x6A0], 0x1D4C0 (= 120000)
0x1803423D0: 48 89 87 F8 06 00 00                mov [rdi+0x6F8], rax     ← hit #10
0x1803423D7: 48 8D AF 10 07 00 00                lea rbp, [rdi+0x710]
0x1803423DE: 48 8D 05 9B 07 00 00                lea rax, [rip+0x79B]
0x1803423E5: 48 8B D6                            mov rdx, rsi
0x1803423E8: 4C 8D 05 61 53 0C 00                lea r8, [rip+0xC5361]
0x1803423EF: 48 89 87 00 07 00 00                mov [rdi+0x700], rax     ← hit #11 (data ptr)
0x1803423F6: 48 8B CD                            mov rcx, rbp
0x1803423F9: E8 A2 F7 01 00                      call rel+0x1F7A2         (option table setup)
0x1803423FE: 48 8D 8F 68 06 00 00                lea rcx, [rdi+0x668]
0x180342405: E8 66 E7 01 00                      call ...
0x18034240A: 48 8B 9F 08 02 00 00                mov rbx, [rdi+0x208]
```

Preamble writes:
- `+0x6A0 = 120000` — F10 flags as libcurl FTP_RESPONSE_TIMEOUT default (ms); also fits Luau GC thresholds or other
- `+0x6F8 = rax` — Luau cb.preresume slot in global_State for Luau 0.748
- `+0x700 = rax` (a different rax, loaded `lea rip+0x79B` so a .text/.rdata pointer) — immediate adjacent to preresume; Fork D: data ptr, not code
- `+0x710` = base of option-table (lea rbp, setup call)
- `+0x668` = subobject passed to cleanup/init helper

Both Luau cb-install and libcurl handle-init hypotheses fit THIS sequence. Disambiguation hinges on what the installed handler (FUN_180343AE0 reachable via `lea rip+0x79B` chain or handed via call arg) actually does at runtime — Fork F21 is actively resolving.

### 3.2 Sites #12–#14 — duphandle pattern (FUN_180344EC0)

Bytes @ 0x180344F00 (112 B, evidence `ev_51fb58fb4a80...`):
```
0x180344F02: 48 8B 8B D8 07 00 00                mov rcx, [rbx+0x7D8]
0x180344F09: 4C 89 74 24 30                      mov [rsp+0x30], r14
0x180344F0E: 48 85 C9                            test rcx, rcx
0x180344F11: 74 12                               je +0x12
0x180344F13: FF 15 37 92 19 00                   call [rip+0x199237]     (clone API 1)
0x180344F19: 48 89 87 10 07 00 00                mov [rdi+0x710], rax     ← #12
0x180344F20: 48 85 C0                            test rax, rax
0x180344F23: 74 34                               je +0x34
0x180344F25: 48 8B 8B E0 07 00 00                mov rcx, [rbx+0x7E0]
0x180344F2C: 48 85 C9                            test rcx, rcx
0x180344F2F: 74 3B                               je +0x3B
0x180344F31: FF 15 19 92 19 00                   call [rip+0x199219]     (clone API 2)
0x180344F37: 48 89 87 18 07 00 00                mov [rdi+0x718], rax     ← #13
0x180344F3E: 48 85 C0                            test rax, rax
0x180344F41: 75 29                               jne +0x29
0x180344F43: 48 8B 8F 10 07 00 00                mov rcx, [rdi+0x710]
0x180344F4A: FF 15 F0 91 19 00                   call [rip+0x1991F0]     (free/release API)
0x180344F50: 33 C0                                xor eax, eax
0x180344F52: 48 89 87 10 07 00 00                mov [rdi+0x710], rax     ← #14 (NULL-reset)
```

Signature: `src->fieldA → clone() → dest->fieldA'; src->fieldB → clone() → dest->fieldB'; if B' failed, free A' and NULL it`. Classic **libcurl `Curl_duphandle` pattern** cloning two string/slist members. +0x7D8 and +0x7E0 source fields in CURL handle, +0x710 and +0x718 dest fields in duplicated CURL handle. **This proves at least one `[rdi+0x6xx..0x7xx]` struct in Potassium is a `Curl_easy` handle, not a Luau global_State.**

### 3.3 Sites #18–#19 — parallel install branches (gap in FUN_18034BB50)

**Branch A** bytes @ 0x18034C2BB..0x18034C2FA (from 192-B read at 0x18034C2C0, evidence `ev_8986856b4d50...`):
```
0x18034C2C3: E8 D8 92 FD FF                      call rel-0x26D28
0x18034C2C8: 85 C0                               test eax, eax
0x18034C2CA: 75 27                               jne +0x27
0x18034C2CC: 48 39 5C 24 40                      cmp [rsp+0x40], rbx
0x18034C2D1: 74 13                               je +0x13
0x18034C2D3: 48 89 9F B0 06 00 00                mov [rdi+0x6B0], rbx       ← +0x6B0=rbx
0x18034C2DA: 48 8B 44 24 40                      mov rax, [rsp+0x40]
0x18034C2DF: 48 89 87 B8 06 00 00                mov [rdi+0x6B8], rax       ← #18 (cb.userthread?)
0x18034C2E6: 48 C7 87 A8 06 00 00 00 00 00 00    mov qword [rdi+0x6A8], 0   ← cb.interrupt = NULL
0x18034C2F1: 33 C0                               xor eax, eax
0x18034C2F3: 8B D8                               mov ebx, eax
0x18034C2F5: E9 BE FA FF FF                      jmp -0x542
```

**Branch B** bytes @ 0x18034C3A0..0x18034C3F0 (from 96-B read at 0x18034C3A0, evidence `ev_de0aef085bc9...`):
```
0x18034C3A4: 85 C0                               test eax, eax
0x18034C3A6: 75 28                               jne +0x28
0x18034C3A8: 48 83 7C 24 40 44                   cmp qword [rsp+0x40], 0x44
0x18034C3AE: 74 17                               je +0x17
0x18034C3B0: 48 C7 87 B0 06 00 00 44 00 00 00    mov qword [rdi+0x6B0], 0x44 ← +0x6B0=0x44 literal
0x18034C3BB: 48 8B 44 24 40                      mov rax, [rsp+0x40]
0x18034C3C0: 48 89 87 B8 06 00 00                mov [rdi+0x6B8], rax       ← #19 (cb.userthread?)
0x18034C3C7: 48 89 9F A8 06 00 00                mov [rdi+0x6A8], rbx       ← cb.interrupt = rbx (NON-NULL!)
0x18034C3CE: 33 C0                               xor eax, eax
0x18034C3D0: 8B D8                               mov ebx, eax
0x18034C3D2: E9 E1 F9 FF FF                      jmp -0x61F
0x18034C3D7: 41 C7 44 24 14 19 00 00 00          mov [r12+0x14], 0x19
0x18034C3E0: 45 8B F0                            mov r14d, r8d
0x18034C3E3: 49 C7 87 C0 06 00 00 00 00 00 00    mov qword [r15+0x6C0], 0   ← NEW SLOT +0x6C0 (via r15)
```

**New findings vs Fork D's cb-install trio:**
- Branch A installs cb.interrupt = **NULL** (matching prior assumption)
- Branch B installs cb.interrupt = **rbx (non-NULL)** — a SECOND code path exists where Potassium installs a non-NULL interrupt handler
- Branch B's `+0x6B0` is a **literal 0x44** (not an rbx pointer), suggesting +0x6B0 is a size/mode field, not a pointer
- Branch B also writes `[r15+0x6C0], 0` — a sibling slot at +0x6C0 (different base register — could be a different struct or the same with aliased address)

Both branches sit in an unanalyzed gap of FUN_18034BB50 (Ghidra's `not_in_procedure` on 0x18034C2DF and 0x18034C3C0 is explained by F10 as "450-byte gap in the non-contiguous body").

### 3.4 Site #9 — foreign alloc @ FUN_18033C550

Bytes @ 0x18033C580 (48 B, evidence `ev_f4a614f87bc5...`):
```
0x18033C580: 8B FA                               mov edi, edx
0x18033C582: 48 8B F1                            mov rsi, rcx
0x18033C585: BA 68 01 00 00                      mov edx, 0x168           (size = 360)
0x18033C58A: B9 01 00 00 00                      mov ecx, 1               (nmemb = 1 — calloc shape)
0x18033C58F: 41 BC 00 02 00 00                   mov r12d, 0x200          (unused here)
0x18033C595: FF 15 BD 1B 1A 00                   call [rip+0x1A1BBD]      (calloc IAT)
0x18033C59B: 48 89 87 68 06 00 00                mov [rdi+0x668], rax     ← #9
0x18033C5A2: 48 8B D8                            mov rbx, rax
0x18033C5A5: 48 85 C0                            test rax, rax
0x18033C5A8: 0F 84 24 01 00 00                   je +0x124
```

`calloc(1, 360)` into `[rdi+0x668]`. Allocating a 360-byte sub-struct. 360 = 45×8 or 15×24 — could be a Luau `TString` table slot, a libcurl headerset, or any C++ object. Foreign/ambiguous.

### 3.5 Site #1 — C++ ctor zero-init (FUN_180121E30)

Bytes @ 0x180121FB1 (47 B, evidence `ev_f4a614f87bc5...` wrong — actually `ev_f4a614f87bc5...` is 48C580; this one is from different read):

Decoded from the 48-B read at 0x180121FB0:
```
0x180121FB1: 48 89 B7 98 06 00 00                mov [rdi+0x698], rsi      (new slot +0x698)
0x180121FB8: 33 C0                               xor eax, eax
0x180121FBA: 0F 11 87 A0 06 00 00                movups [rdi+0x6A0], xmm0  (zero +0x6A0..+0x6AF)
0x180121FC1: 0F 11 87 B0 06 00 00                movups [rdi+0x6B0], xmm0  (zero +0x6B0..+0x6BF)
0x180121FC8: 0F 11 87 C0 06 00 00                movups [rdi+0x6C0], xmm0  (zero +0x6C0..+0x6CF)
0x180121FCF: 48 89 87 D0 06 00 00                mov [rdi+0x6D0], rax      ← #1 (zero)
0x180121FD6: C7 87 D8 06 00 00 3C 00 00 00       mov [rdi+0x6D8], 0x3C     (= 60)
```

Classic **MSVC C++ constructor zero-init block**: `movups xmm0` three times zeros 48 bytes, then +0x6D0 cleared and +0x6D8 set to 60. The struct here has fields at +0x698..+0x6D8+ — if this is the Luau global_State, then this is Luau VM init. If libcurl `Curl_easy`, then C++ handle zero-ctor. Either fits.

### 3.6 Sites #15–#17 and #21 — resource storage at +0x738/+0x740

Bytes @ 0x180346A30 (64 B, evidence `ev_6607a1797a2e...`):
```
0x180346A32: 44 38 BF 89 03 00 00                cmp bpl, [rdi+0x389]
0x180346A39: 74 07                               je +0x07
0x180346A3B: 48 8B 8F 80 00 00 00                mov rcx, [rdi+0x80]
0x180346A42: FF 15 08 77 19 00                   call [rip+0x197708]       (IAT call)
0x180346A48: 48 89 87 38 07 00 00                mov [rdi+0x738], rax      ← #15 (store API result)
0x180346A4F: 48 8B D0                            mov rdx, rax
0x180346A52: 48 85 C0                            test rax, rax
0x180346A55: 0F 85 8E 01 00 00                   jnz +0x18E
0x180346A5B: B8 1B 00 00 00                      mov eax, 0x1B             (= 27, errno-ish?)
0x180346A60: E9 D0 03 00 00                      jmp +0x3D0
```

Pattern: read something from `[rdi+0x80]`, call API (likely open/create), store return in `[rdi+0x738]`. If NULL, set return to 0x1B (27) and jump to error path. 0x1B is `EEXIST`/`EEXIST`-ish or CURL error `CURLE_FTP_WEIRD_SERVER_REPLY`=27 in libcurl → **libcurl FTP error code match** strengthens Fork F10's libcurl hypothesis for FUN_180342380/FUN_180346930 cluster.

Bytes @ 0x1803B09A0 (48 B, evidence `ev_5f208b50ca1d...`):
```
0x1803B0A2: 48 8B 54 24 58                      mov rdx, [rsp+0x58]
0x1803B0A7: 48 89 97 40 07 00 00                mov [rdi+0x740], rdx       (new sibling slot +0x740)
0x1803B0AE: FF 15 F4 B1 03 00                   call [rip+0x3B1F4]         (IAT)
0x1803B0B4: 48 89 87 38 07 00 00                mov [rdi+0x738], rax       ← #21
0x1803B0BB: 48 85 C0                            test rax, rax
0x1803B0BE: 74 2B                               je +0x2B
0x1803B0C0: 4C 8B 44 24 58                      mov r8, [rsp+0x58]
0x1803B0C5: 48 8B C8                            mov rcx, rax
0x1803B0C8: 48 8B 54 24 50                      mov rdx, [rsp+0x50]
0x1803B0CD: E8 E6 6C                            call ...
```

Same pattern. Fields +0x738 and +0x740 are a related pair. Possibly `ptr/len` pair or `handle/context` pair.

### 3.7 Site #20 — zero-init pair at +0x6D8/+0x6E8

Bytes @ 0x1803AE270 (48 B, evidence `ev_14c1d73706...`):
```
0x1803AE274: E8 57 F1 FB FF                     call rel-0x40EA9
0x1803AE279: 0F 57 C0                            xorps xmm0, xmm0
0x1803AE27C: 33 C0                               xor eax, eax
0x1803AE27E: 0F 11 87 D8 06 00 00                movups [rdi+0x6D8], xmm0   (zero +0x6D8..+0x6E7)
0x1803AE285: 48 89 87 E8 06 00 00                mov [rdi+0x6E8], rax       ← #20 (zero)
0x1803AE28C: 48 8D 86 D8 06 00 00                lea rax, [rsi+0x6D8]
```

Zero-init of 24 bytes at +0x6D8..+0x6EF. The `lea rax, [rsi+0x6D8]` on next line suggests the destination struct is being passed to another init routine. `rsi` here plays the role of `rdi` in the mirror struct — same-type dest/src init helper.

## 4. New slot writes discovered (outside `48 89 87` pattern)

| VA | Bytes | Decode | Slot |
|---|---|---|---|
| 0x1803423C5 | `48 C7 87 A0 06 00 00 C0 D4 01 00` | `mov qword [rdi+0x6A0], 120000` | **+0x6A0 preamble literal** |
| 0x18034C2D3 | `48 89 9F B0 06 00 00` | `mov [rdi+0x6B0], rbx` | **+0x6B0 (rbx branch A)** |
| 0x18034C2E6 | `48 C7 87 A8 06 00 00 00 00 00 00` | `mov qword [rdi+0x6A8], 0` | **+0x6A8 cb.interrupt NULL branch A** |
| 0x18034C3B0 | `48 C7 87 B0 06 00 00 44 00 00 00` | `mov qword [rdi+0x6B0], 0x44` | **+0x6B0 (literal branch B)** |
| 0x18034C3C7 | `48 89 9F A8 06 00 00` | `mov [rdi+0x6A8], rbx` | **+0x6A8 cb.interrupt rbx branch B (non-NULL!)** |
| 0x18034C3E3 | `49 C7 87 C0 06 00 00 00 00 00 00` | `mov qword [r15+0x6C0], 0` | **+0x6C0 (via r15)** |
| 0x180121FB1 | `48 89 B7 98 06 00 00` | `mov [rdi+0x698], rsi` | +0x698 (rsi) |
| 0x180121FBA | `0F 11 87 A0 06 00 00` | `movups [rdi+0x6A0], xmm0` | +0x6A0 (xmm zero) |
| 0x180121FC1 | `0F 11 87 B0 06 00 00` | `movups [rdi+0x6B0], xmm0` | +0x6B0 (xmm zero) |
| 0x180121FC8 | `0F 11 87 C0 06 00 00` | `movups [rdi+0x6C0], xmm0` | +0x6C0 (xmm zero) |
| 0x180121FD6 | `C7 87 D8 06 00 00 3C 00 00 00` | `mov dword [rdi+0x6D8], 60` | +0x6D8 (= 60) |
| 0x1803AE27E | `0F 11 87 D8 06 00 00` | `movups [rdi+0x6D8], xmm0` | +0x6D8 (xmm zero) |
| 0x1803B0A7 | `48 89 97 40 07 00 00` | `mov [rdi+0x740], rdx` | +0x740 (rdx) |

**Fork D's cb-install trio was INCOMPLETE** — there's a sibling branch at 0x18034C3C0 where `cb.interrupt = rbx (non-NULL)` instead of NULL. Phase C clone must decide which branch to emit or emit both guarded by a predicate.

## 5. Phase C implications

1. **Preresume install (hit #10 @ 0x1803423D0)**: Fork D says Luau cb.preresume, Fork F10 says libcurl FTP state slot. Hit #15 (`mov eax, 0x1B` on NULL return from +0x738 API call) **supports libcurl** since 0x1B = `CURLE_FTP_WEIRD_SERVER_REPLY`. Hit #12-14 (duphandle pattern cloning +0x7D8/+0x7E0 → +0x710/+0x718) **strongly supports libcurl** for at least some of these structs. **F21 disambiguation outcome is the trigger**: if `libcurl`, retract plan §1 entirely. If `Luau`, the libcurl-shape hits (12/13/14/15/16/17/21) belong to libcurl structs which happen to live in the same binary, and the Luau installer is a separate struct instance.

2. **Dual install branches**: Phase C handler install sequence must mirror branch A OR B. If targeting Luau cb-install, emit branch A (interrupt=NULL). If some code path needs non-NULL interrupt, emit branch B semantics. Owner/Fork F21 decides.

3. **+0x700 adjacent slot** (hit #11): Potassium always writes +0x6F8 and +0x700 back-to-back. Phase C clone must emit the +0x700 data-ptr write in the same sequence, with a valid pointer target (Fork D: lands in `.rdata`, not code).

4. **+0x6A0 preamble literal 120000**: this write precedes every preresume install. Phase C must emit it as part of the install prologue. Semantic meaning unresolved (FTP response timeout vs Luau GC step vs other).

5. **Pattern completeness caveat**: this scan only catches `mov [rdi+disp32], rax`. Writes using rbx/rcx/rdx/r8-r15 as source, immediate stores, SSE stores, or non-rdi base registers are not captured. Full struct-field write inventory would need `48 89 ?? ?? ?? ?? ??`, `48 C7 87 ??`, `0F 11 87 ??`, `49 89 ??`, etc. patterns — out of scope for F76.

## 6. Scope drift note

One out-of-scope observation noted: Fork F10's "libcurl FTP state machine" hypothesis gained independent support from hit #15's `mov eax, 0x1B` on NULL — matches `CURLE_FTP_WEIRD_SERVER_REPLY`. F21 should confirm.

Binary closed. No commits.
