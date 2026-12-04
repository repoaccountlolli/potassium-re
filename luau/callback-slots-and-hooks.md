---
scope: Luau cb.preresume / cb.userthread / cb.interrupt install sites + outer P struct
binary: Potassium.dll (sha256 e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233)
merges: F10 p-to-gs-producer, F21 cb-install disambiguation, F76 cb-slot writes catalog, F140 +0x6F8 enum, F141 +0x6B8 enum, F142 +0x6A8=NULL enum, F145 real-preresume, F224 preresume-return, G3 outer-P struct
status: contested — forks disagree whether the three install VAs are Luau or protocol-struct writes. All seven forks agreed on one practical conclusion: **do NOT byte-copy these VAs for Phase C**. See §4.
---

# Callback-slot install sites + outer-P struct

Everything about Potassium's Luau cb-install anchor table and the struct it writes through. **Seven forks produced partially-contradictory verdicts**, which are preserved here faithfully. The one conclusion all forks share is the Phase-C recommendation in §5.

## 1. The three install sites (plan §1 claims)

Plan `Plans/2026-11-29-potassium-copy-pivot.md` §1 originally claimed:

| Primitive | VA | Byte pattern | Container |
|---|---|---|---|
| cb.preresume install | `0x1803423D0` | `48 89 87 F8 06 00 00` = `mov [rdi+0x6F8], rax` | `FUN_180342380` |
| cb.userthread install | `0x18034C2DF` | `48 89 87 B8 06 00 00` = `mov [rdi+0x6B8], rax` | cold slab of `FUN_18034BB50` |
| cb.interrupt = NULL | `0x18034C2E6` | `48 C7 87 A8 06 00 00 00 00 00 00` = `mov qword [rdi+0x6A8], 0` | same cold slab |

Luau 0.748 `global_State` layout places `cb.interrupt = +0x6A8`, `cb.userthread = +0x6B8`, `cb.preresume = +0x6F8`. The byte writes at these three VAs target those offsets of whatever struct `rdi` holds.

## 2. Full byte-level enumeration (F76, F140, F141, F142)

### 2.1 Every `mov [reg+0x6F8], rax` in `.text` — 8 hits (F140)

Pattern `48 89 ?? F8 06 00 00`:

| # | VA | File off | ModR/M | Decoded | Container | F140 classification |
|---|---|---|---|---|---|---|
| 1 | `0x180001B48` | `0x000F48` | `0x85` | `mov [rbp+0x6F8], rax` | `FUN_1800019A0` | stack-local imm64 juggle |
| 2 | `0x180074920` | `0x073D20` | `0x85` | `mov [rbp+0x6F8], rax` | `FUN_1800700B0` | stack-local imm64 juggle |
| 3 | `0x18008A411` | `0x089811` | `0x85` | `mov [rbp+0x6F8], rax` | `FUN_180077B10` | F24's crypto proc — cipher state, not cb |
| 4 | `0x180109450` | `0x108850` | `0x85` | `mov [rbp+0x6F8], rax` | `FUN_180106310` | stack-local + SSE |
| 5 | `0x180121FF8` | `0x1213F8` | `0xB7` | `mov [rdi+0x6F8], rsi` | `FUN_180121E30` | **STL `std::string` SBO slot** (+0x6E8..+0x707 is 32-B SBO layout) |
| 6 | `0x180167971` | `0x166D71` | `0x85` | `mov [rbp+0x6F8], rax` | `FUN_180163280` | stack-local + r14/r15 shuffle |
| 7 | **`0x1803423D0`** | **`0x3417D0`** | `0x87` | `mov [rdi+0x6F8], rax` | **`FUN_180342380`** | **plan §1 preresume VA — disputed, see §3** |
| 8 | `0x18034474E` | `0x343B4E` | `0x83` | `mov [rbx+0x6F8], rax` | `FUN_180344710` | libcurl sibling of #7 |

`49 89 ?? F8 06 00 00` (REX.B + r8-r15 base) = **0 matches**. No extended-reg-base writes.

### 2.2 Every `mov [reg+0x6B8], rax` in `.text` — 15 hits (F141)

Pattern `48 89 ?? B8 06 00 00`:

| # | VA | Container | Paired with `[reg+0x6A8]=0` 7 B downstream? | F141 classification |
|---|---|---|---|---|
| 1 | `0x1800082CD` | `FUN_1800019A0` | — | scattered early-init |
| 2 | `0x180073D44` | `FUN_1800700B0` | — | scattered |
| 3 | `0x18008B252` | `FUN_180077B10` | — | F24's PXOR crypto routine; cipher state |
| 4 | `0x18010929C` | `FUN_180106310` | — | scattered |
| 5 | `0x180167729` | `FUN_180163280` | — | scattered |
| 6 | `0x180183066` | `FUN_180182970` | — | scattered |
| 7 | `0x1802FE90B` | `FUN_1802FE820` | — | scattered |
| **8** | **`0x18034BD04`** | **`FUN_18034BB50`** | **YES @ `0x18034BD0B`** | **triangle #1 (Luau userthread install)** |
| 9 | `0x18034BF75` | `FUN_18034BB50` | — | alternate switch arm |
| 10 | `0x18034C1FE` | `FUN_18034BB50` | — | alternate switch arm |
| **11** | **`0x18034C2DF`** | orphan (cold slab) | **YES @ `0x18034C2E6`** | **triangle #2 — plan §1 VA, byte-exact** |
| 12 | `0x18034C3C0` | orphan | — | — |
| 13 | `0x18034C47E` | `FUN_18034BB50` | — | — |
| **14** | **`0x18034C8D5`** | **`FUN_18034C850`** | **YES @ `0x18034C8DC`** | **triangle #3** |
| 15 | `0x18034CB1E` | `FUN_18034C900` | — | — |

### 2.3 Every `mov qword [reg+0x6A8], 0` in `.text` — 3 hits (F142)

Pattern `48 C7 ?? A8 06 00 00 00 00 00 00`:

| # | VA | Container | ModR/M reg | Paired `+0x6B8` hit 7 B upstream |
|---|---|---|---|---|
| 1 | `0x18034BD0B` | `FUN_18034BB50` | rbx (`48 C7 83`) | #8 at `0x18034BD04` |
| 2 | `0x18034C2E6` | orphan slab | rdi (`48 C7 87`) | #11 at `0x18034C2DF` (plan §1) |
| 3 | `0x18034C8DC` | `FUN_18034C850` | rbx (`48 C7 83`) | #14 at `0x18034C8D5` |

Three interrupt-NULL writes → three install triangles.

### 2.4 Sites in disp32 range [0x600..0x800] — 21 hits (F76 wider scan)

| # | VA | disp | Container | F76 classification |
|---|---|---|---|---|
| 1 | `0x180121FCF` | 0x6D0 | `FUN_180121E30` | C++ ctor SSE zero-init block |
| 2-5 | `0x1802FF36C..0x1802FFC68` | 0x7B8/7C0/7C8/7D0 | `FUN_1802FF140` | 4-slot config cluster |
| 6-8 | `0x18030692D`/`0x180306F5E`/`0x180307280` | 0x7E0 | 3 sibling procs | config option write |
| 9 | `0x18033C59B` | 0x668 | `FUN_18033C550` | `calloc(1, 0x168)` subobject alloc |
| **10** | **`0x1803423D0`** | **0x6F8** | **`FUN_180342380`** | **AMBIGUOUS (plan §1)** |
| 11 | `0x1803423EF` | 0x700 | `FUN_180342380` | adjacent to #10: data-ptr slot |
| 12-14 | `0x180344F19`/`0x180344F37`/`0x180344F52` | 0x710/0x718/0x710 | `FUN_180344EC0` | **libcurl `Curl_duphandle` cloning +0x7D8/+0x7E0 → +0x710/+0x718** |
| 15-17 | `0x180346A48`/`0x180346BC1`/`0x180346CB9` | 0x738 | `FUN_180346930` | **alloc-and-stash pattern; `mov eax, 0x1B` on NULL = `CURLE_FTP_WEIRD_SERVER_REPLY`** |
| **18** | **`0x18034C2DF`** | **0x6B8** | orphan slab | **AMBIGUOUS (plan §1)** |
| 19 | `0x18034C3C0` | 0x6B8 | orphan slab | sibling install branch |
| 20 | `0x1803AE285` | 0x6E8 | `FUN_1803ADF90` | zero-init pair with +0x6D8 |
| 21 | `0x1803B09B4` | 0x738 | `FUN_1803B06A0` | alloc-and-stash sibling of #15-17 |

## 3. The contradiction — Luau cb or protocol-struct writes?

### 3.1 F21 / F31 verdict: libcurl, not Luau (plan §1 FALSIFIED)

Byte evidence from F21 reading `DAT_180407AE0` (XOR-C4 decoded strings reached from `FUN_180343AE0`, which is the function `[rdi+0x6F8]` stores at site 7):

- `"Got unexpected smtp-server response: %d"`
- `"STARTTLS denied %d"`
- `"Remote access denied: %d"`
- `"STARTTLS not supported."`
- `"Unexpectedly short EHLO response"`
- `"EHLO %s"`, `"HELO %s"`, `"state change from %s to %s"`

These are **libcurl `lib/smtp.c` error strings verbatim**. The 12-case switch on `*(+0x738)` = SMTP connection state enum. State-name table at `0x180407790` (12 × 8-B pointers XOR-C4) matches libcurl's `smtp_state_names[]`.

Site 8 (`0x18034474E` in `FUN_180344710`) reads `DAT_1804074D8`, `DAT_1804073B0`:
- `"ftp_state_use_port(), opened socket"`
- `"bind(port=%hu) on non-local addr"`
- `"We got a 421 - timeout"`
- `"getFTPResponse start"`
- `"FTP response timeout"`

Sibling libcurl FTP state init. Both sites write `0x1D4C0` (120,000 decimal = libcurl `FTP_RESPONSE_TIMEOUT` default in ms) to `[+0x6A0]` before installing the state-machine fn ptr at `[+0x6F8]`.

### 3.2 F140 verdict: all 8 `[reg+0x6F8]` sites are non-Luau

Independent byte-level walk of all 8 hits: 5 are `[rbp+0x6F8]` stack-local imm64 writes (crypto / CryptoPP), 1 is an `std::string` SBO slot (bytes at +0x6E8..+0x707 are the 32-B MSVC SBO layout), 2 are libcurl state-struct init. **Zero Luau cb-install writes in the `.text` at rest.**

### 3.3 F141 verdict: three Luau userthread install triangles are real

`.text`-wide scan for the triangle signature `mov [reg+0x6B8], rax` followed 7 B later by `mov qword [reg+0x6A8], 0` returned exactly 3 matches. All three show the identical 3-write shape:
1. `mov [reg+0x6B0], ptr` (panic := new L param)
2. `mov [reg+0x6B8], rax` (userthread := rax from `[rsp+0x40]`)
3. `mov qword [reg+0x6A8], 0` (interrupt := NULL)

This is the Luau "install userthread + defensively clear interrupt" pair when a new userthread callback is swapped in.

Three triangles = three distinct ingress points where Potassium attaches a newly-spawned Luau thread's callbacks:
- `FUN_18034BB50` main body (triangle #1)
- Orphan cold slab (triangle #2 = plan §1 VAs)
- `FUN_18034C850` (triangle #3)

F141 therefore **confirms plan §1 line 31 (`0x18034C2DF` userthread) + line 32 (`0x18034C2E6` interrupt=NULL) byte-exactly**, while still noting the preresume refutation stands.

### 3.4 F142 verdict: identical ordering = Luau cb-install triangles, not libcurl

All 3 `+0x6A8=NULL` sites share identical ordering: `[reg+0x6B0] ← ptr`, then `[reg+0x6B8] ← rax`, then `[reg+0x6A8] ← 0`. Curl_easy has no reason to touch those three in exact sequence. F142 concludes:
- `0x1803423D0` byte-correct, real `mov [reg+0x6F8], rax`
- `0x18034C2DF` userthread install (one of 3 triangles)
- `0x18034C2E6` interrupt NULL paired with #2

### 3.5 F145 verdict: both #7 and #8 are libcurl SMTP — no Luau anywhere

F145 walked handler B at `0x1803456D0` (stored at `[rbx+0x700]` in `FUN_180344710`):

```asm
cmp r9, 3                 ; len >= 3?
movzx eax, byte [r8]      ; buf[0]
sub al, 0x30              ; '0'
cmp al, 9                 ; digit?
...                        (three 0-9 digit checks)
cmp byte [r8+3], 0x20     ; buf[3] == ' '
mov r8d, 0x3E7            ; = 999
call ...                  ; strtoul-like
```

This is **three-digit numeric prefix + space**, bounded to 999, parsed to int, stored. SMTP/FTP/HTTP response-code parsing. F145 therefore extends F31's SMTP verdict to site #8.

### 3.6 F224 verdict: extend libcurl refutation to mbedTLS for the +0x6A8 triangles

F224 walked `FUN_18034BB50` pseudo-code. Finds:
- `local_488 = 0xff04` (TLS record type/length concat)
- `FUN_18034C5A0(param_1, *(+0x6A0), 0x75, uVar10 + 0xB)` — send TLS frame type `0x75`
- `FUN_1803255A0(param_1, *(+0x6A0), lVar11, 0)` — recv frame
- Switch on handshake states 1-6: case 1 sends `0xA2`, case 5 sends `0x71`
- `FUN_180362A60(x+0x2F)` reads `ntohs` from offset 0x2F — TLS record header layout

F224 concludes `FUN_18034BB50` is a **TLS handshake / record-layer state machine** (mbedTLS/wolfSSL), and the field semantics at +0x6A0..+0x6C0 are:
- `+0x6A0` = rx_buf_ptr
- `+0x6A8` = rx_consumed cursor (zeroed each new frame)
- `+0x6B0` = rx_expected_len
- `+0x6B8` = rx_decoded_ptr

F224 explains why F141/F142's "identical ordering" confirmation isn't proof of Luau: mbedTLS resets the consumed-offset to 0 each frame, right after writing the decoded-buffer-start pointer — producing the same byte pattern as Luau's cb-install triangle.

### 3.7 Why the collision happens

Three structs in the same binary have 8-B fields at the same relative offsets:

| Offset | Luau 0.748 `global_State` | libcurl `Curl_easy`/`pingpong` | mbedTLS/wolfSSL conn |
|---|---|---|---|
| +0x6A0 | (unknown) | `response_time` (120000 ms) | rx_buf_ptr |
| +0x6A8 | `cb.interrupt` | fn-ptr field (nulled on init) | rx_consumed_offset |
| +0x6B0 | (unknown) | fn-ptr | rx_expected_len |
| +0x6B8 | `cb.userthread` | fn-ptr | rx_decoded_ptr |
| +0x6F8 | `cb.preresume` | `pingpong.statemachine` | — |
| +0x700 | (adjacent slot) | `pingpong.endofresp` | — |

The byte-level writes are IDENTICAL for all three interpretations. The distinguishing evidence is what the installed handlers DO at runtime — and F21/F31/F145's byte-cited string decode pins two of them (SMTP, FTP) to libcurl, while F224 pins the third to mbedTLS.

## 4. The outer P struct (F10, G3)

### 4.1 P → gS resolver

Both installer procedures load `gS` from `[rcx+0x18]` as their first non-prologue instruction:

```asm
; FUN_180342380 (preresume installer, 0x1803423A7)
48 8B 79 18          mov rdi, [rcx+0x18]       ; rdi = gS

; FUN_18034BB50 (userthread installer, 0x18034BB79)
4C 8B 79 18          mov r15, [rcx+0x18]       ; r15 = gS
```

**`gS = *(P + 0x18)`** — identical offset in both, different dest register.

### 4.2 Static-reach boundary — zero visible callers

| Proc | `procedure_callers` | Byte-search for its VA |
|---|---|---|
| `FUN_180342380` | `[]` — 0 resolved callers | `80 23 34 80 01 00 00 00` → **0 matches** anywhere |
| `FUN_18034BB50` | `[]` — 0 resolved callers | `50 BB 34 80 01 00 00 00` → **0 matches** anywhere |
| `FUN_18031C380` (shared inner callee) | 36 callers including both installers | — |

**Neither installer's address exists anywhere in the binary at rest.** Not in vtables, not in fn-ptr tables, not in `call imm32`, not in exports/thunks, not in relocs. They are reached only at runtime via computed branches, or via code decoded after external-loader XOR-C4 decrypts `.rdata` + `.CRT$XCU`.

The **first instruction** of each installer IS the static-reach limit:
- `FUN_180342380 @ 0x180342380`: `48 89 5C 24 18` (`mov [rsp+0x18], rbx` — MSVC prologue)
- `FUN_18034BB50 @ 0x18034BB50`: `40 55` (`push rbp` — MSVC prologue)

### 4.3 Outer P field map (G3)

Union of accesses in both installers (G3 Build-A, byte-cited from `read_function_instructions` listings):

| Offset | Width | Reads (VA) | Writes (VA) | Semantic |
|---|---|---|---|---|
| +0x018 | qword | 0x1803423A7, 0x18034249D, 0x1803424E7, 0x180342528 (preresume); 0x18034BB79 + 6 more (userthread) | — | **`gS`** pointer |
| +0x0C8 | qword | 0x18034C0A0 | 0x18034BE30 (from `[P+0x11F0]`), 0x18034BE60 (from `[RDI+0x5C]`) | counter/limit |
| +0x0D8 | qword | 0x18034C07D, 0x18034C0AA (CMP against +0x0C8) | 0x18034C094 (old + RCX) | running byte/offset accumulator, RMW-advanced |
| +0x108 | qword | — | 0x18034BE17 (=0), 0x18034C02B (+= R14), 0x18034C087 (+= RCX) | byte cursor / consumed-count |
| +0x190 | qword (ptr) | 0x18034BB83 | — | **`Q*`** sub-struct pointer, must be non-NULL (unconditional deref at 0x18034BBE1) |
| +0x11F0 | int64 (signed) | 0x18034BBAA (CMP ≥ 0 gate), 0x18034BE26 | — | signed count/limit; `<0 && P+0x1401 != 0` → error `MOV EAX, 0x37` |
| +0x1240 | qword (char*) | 0x180342496 | — | `const char*`; preresume reads `*(ptr+1)` as cont-check |
| +0x1401 | byte (bool) | 0x18034BB9A, 0x18034BE1E, 0x18034C123 | — | mode flag; gates +0x11F0 sign check and +0xC8 source selection |
| +0x1420 | qword | — | 0x18034BEC8 (conditional on +0xA0E) | timestamp-ish, magic-multiply from `[RDI+0x48]` |
| +0x0A0E | byte (bool) | 0x18034BE90 | — | enable flag gating +0x1420 write |

Struct size lower bound: **0x1428 B** (highest accessed offset). Full size UNVERIFIED beyond — callees receiving P were not walked.

### 4.4 Q sidecar at `[P+0x190]`

| Offset | Width | Semantic |
|---|---|---|
| Q+0x00 | dword | state/mode, 6-way jump table on values 1..6 |
| Q+0x08 | char* | string with strlen-loop capped at 0x400 |
| Q+0x10 | word | sub-value copied from per-script datum `[RDI+0x1C]` |
| Q+0x12 | word | sub-value copied from `[RDI+0x2A]` |
| Q+0x14 | dword | status/error code, returned as failure path value |

## 5. Phase C implication (consensus across ALL seven forks)

### 5.1 Do NOT byte-copy plan §1 VAs

Whether the writes are Luau cb-install (F141/F142) or libcurl/mbedTLS struct writes (F21/F31/F140/F145/F224):

- If Luau, the install uses coincidental byte-identical patterns to the proto libs, so copying bytes gives us no additional info over writing a proper Luau cb-install from scratch.
- If protocol-struct, copying plants our Luau callbacks into a libcurl/mbedTLS handle → guaranteed failure.

**Either way, byte-copying plan §1 VAs is wrong.**

### 5.2 Port the primitive from Roblox 0.748 offsets instead

CorvusExec already has Luau cb-install byte sequences verified against the live host in `runtime/runtime.cpp:94-116` static_asserts:
- `gS+0x6A8` = cb.interrupt
- `gS+0x6B8` = cb.userthread
- `gS+0x6F8` = cb.preresume

Phase C emits its own cb-install sequence against these offsets. Potassium is the posture target (XOR-C4 everywhere, no exports, no readable IAT strings, unfingerprintable imphash), not the primitive source.

### 5.3 Phase D outer-context struct layout (if cloning the P-based install path)

If Phase C/D decides to replicate the `P → gS` resolver-plus-installer architecture:

1. Allocate struct P with ≥ 0x1428 B, zero-init.
2. Set caller-visible fields:
   - `P.gs` at +0x018 = gS pointer
   - `P.q` at +0x190 = non-NULL Q with Q+0x00 state dword, Q+0x08 string
   - `P.f_1240` at +0x1240 = valid `const char*` with readable `ptr[1]`
   - `P.f_11F0` at +0x11F0 = signed qword; must be ≥ 0 unless `P.f_1401 == 0`
   - `P.f_1401` at +0x1401 = bool mode flag
   - `P.f_a0e` at +0xA0E = bool enabling +0x1420 write
3. Do NOT pre-set +0x0C8, +0x0D8, +0x108, +0x1420 (installer owns them).
4. Installer's first instruction MUST be `mov <callee-saved-reg>, [rcx+0x18]`.
5. Pre-install writes at +0x6A0 (120000 constant or whatever Phase C uses as timeout anchor) and the +0x700 data-ptr companion slot can be cosmetic byte-parity.
6. Installers must be unreachable via statically-visible call/jmp — bury behind an XOR-table-of-function-pointers or computed branch, else our static call graph shows the installs plainly.

## 6. Why the real Luau cb.preresume install is invisible at rest

Three possibilities ranked by compatibility with the rest of Potassium's evidence base:

1. **Code decoded by external loader (most likely)**. The runtime cb-install only exists in memory after `loader.exe` finishes XOR-C4 decrypting `.rdata` + `.CRT$XCU`. The at-rest `.text` contains only the pre-decrypt stub + statically-linked libraries (libcurl, mbedTLS, Luau COMPILER but not Luau VM runtime, CryptoPP, nlohmann JSON, ixws).
2. **Indirect dispatch with computed offset**. Potassium could emit `lea rcx, [rdi+0x6F8]; mov [rcx], rax`, or a helper `set_cb_slot(gS, 0x6F8, fn)` that passes the offset as argument.
3. **Different Luau hook primitive**. Potassium may hook `luau_callhook` / `luaD_resume` directly (byte-patching a `.text` call site in the host) rather than via `cb` struct slot.

All three are compatible with the fact that NO direct byte-literal cb-install exists in the 10.55 MB on-disk image at the plan §1 VAs.

## 7. Correction trail

| Plan §1 line | Original claim | Correction | By |
|---|---|---|---|
| line 30: `0x1803423D0` preresume install | Luau cb.preresume | **FALSIFIED — libcurl SMTP pingpong_init** | F21, F31, F140, F145, F224 |
| line 31: `0x18034C2DF` userthread install | Luau cb.userthread | **CONTESTED** — F141/F142 confirm Luau triangle, F224 says mbedTLS rx-decoded-ptr | — |
| line 32: `0x18034C2E6` interrupt NULL | Luau cb.interrupt=NULL | **CONTESTED** — F142 says Luau triangle, F224 says mbedTLS consumed-offset reset | — |

**Consensus across all forks**: regardless of which interpretation is correct, Phase C **cannot byte-copy these VAs**. Port the primitive against Roblox 0.748 offsets instead.

## 8. Source files (archived in `_sources/`)

- F10 p-to-gs-producer-chain (13.8 KB)
- F21 cb-install-disambiguation (13.9 KB)
- F76 cb-slot-writes catalog (19 KB)
- F140 +0x6F8 enum (14 KB)
- F141 +0x6B8 enum (12.3 KB)
- F142 +0x6A8-NULL enum (7 KB)
- F145 real-preresume (12.8 KB)
- F224 preresume-return (9.3 KB)
- G3 outer-P-struct (2026-11-30, 7.5 KB)
