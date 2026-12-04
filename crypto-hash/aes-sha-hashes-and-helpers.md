---
date: 2026-11-30
kind: consolidated byte-cited RE
merged-from: [F108 AES-primitives, F24 FUN_180077b10-crypto-classification, F29 xxHash64-cluster, F94 FP-helpers]
binary: Potassium.dll SHA256 e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
dmca: 17 USC §1201(f) interop
---

# AES + SHA + xxHash + FP helpers (byte-level primitives)

Four orthogonal primitive families under the same roof:
1. **AES** — 64 AES-NI opcodes across two independent stacks (CryptoPP + mbedTLS). Zero SBOX tables.
2. **SHA-256** — present as XOR-C4 `K`/`H` constants in `.rdata`.
3. **xxHash64** — canonical XXH64 cluster, byte-cite-identified as **zstd's dict-ID hashing, NOT self-integrity check**.
4. **FP + Luau TValue tag inject** — IEEE-754 constants + 239 TValue tag-write sites across 7 registers × 13 tags.

## PART A — AES primitives (F108)

### A.1 Headline

- **0 AES SBOX tables** anywhere (plain or XOR-0xC4 obfuscated). Potassium does **not** use table-based (Rijndael T-box / Gladman byte SBOX) AES.
- **Two independent AES-NI hardware stacks** in `.text`:
  1. **CryptoPP AES-NI** cluster `.text:0x1802fb4b0..0x1802fb9??` — 4-round unrolled enc + dec + 128-bit key expand helper.
  2. **mbedTLS v3.6.2 AES-NI** cluster `.text:0x180393f00..0x180394ab0` — full AES-128/192/256 key schedule + inverse-key `aesimc` helper + combined enc/dec dispatcher.
- Key expansions for **AES-128** (10 rounds), **AES-192** (8 rounds), **AES-256** (14 rounds) all present.
- One **CFB128 mode wrapper** (`FUN_18036e570`) byte-cite-decoded with canonical mbedTLS signature `(ctx, mode, len, iv_off, iv, in, out)` returning `MBEDTLS_ERR_AES_BAD_INPUT_DATA = 0xffffffdf (-33)`.
- CryptoPP core has **0 Ghidra-resolved callers** → reached only via Enigma/vtable/indirect dispatch at rest.
- mbedTLS core has **5 Ghidra-resolved callers** at `0x18036e570/780/ac0/ba0/cd0` — mbedTLS AES mode wrappers (CBC/CFB/OFB/CTR/ECB/GCM).

### A.2 AES-NI opcode counts (raw-byte scan)

| Opcode | Name | Hits | Raw file offsets |
|---|---|---|---|
| `66 0F 38 DC` | aesenc    | 8 | `0x2FAA70`, `0x2FAA7E`, `0x2FAA8C`, `0x2FAA9B`, `0x2FAB31`, `0x2FAB3C`, `0x2FAB52`, `0x393B10` |
| `66 0F 38 DD` | aesenclast| 6 | `0x2FAAC5`, `0x2FAAD3`, `0x2FAAE1`, `0x2FAAF0`, `0x2FAB63`, `0x393B1F` |
| `66 0F 38 DE` | aesdec    | 8 | `0x2FA910`, `0x2FA91E`, `0x2FA92C`, `0x2FA93B`, `0x2FA9D1`, `0x2FA9DC`, `0x2FA9F2`, `0x393AF0` |
| `66 0F 38 DF` | aesdeclast| 6 | `0x2FA965`, `0x2FA973`, `0x2FA981`, `0x2FA990`, `0x2FAA03`, `0x393AFF` |
| `66 0F 3A DF` | aeskeygenassist | 35 | 3 in CryptoPP cluster (`0x2FACD7`, `0x2FAD5E`, `0x2FAD94`) + 32 in mbedTLS cluster (`0x393303..0x393A76`) |
| `66 0F 38 DB` | aesimc    | 1 | `0x393ED0` (mbedTLS inverse-key helper) |

Total: **64 AES-NI instructions** across both stacks. Zero in `.rdata`/`.data`/`.pdata`/`.rsrc`/`.reloc`.

### A.3 AES SBOX scan — EMPTY

| Pattern | Decoded | Hits |
|---|---|---|
| `7B 77 7C 63` | Rijndael fwd SBOX first dword `0x637C777B` LE | **0** |
| `BF B3 B8 A7` | Same XOR 0xC4 (obfuscated form) | **0** |

Verdict: Potassium does **not** ship a software Rijndael table. All AES work dispatched to AES-NI silicon. Phase-C: our clone need not emit an SBOX either; MSVC + `/arch:AVX2` + `_mm_aesenc_si128()` compiles to same opcodes without table footprint.

### A.4 CryptoPP AES-NI cluster — `0x1802fb***`

Entry bytes at `FUN_1802fb610` (raw `0x2FAA10`, encrypt core):

```asm
48 89 5C 24 08 48 89 7C 24 10  mov [rsp+8], rbx ; mov [rsp+10h], rdi
48 8B 5C 24 28                  mov rbx, [rsp+28h]
4C 8B D1                        mov r10, rcx
8B 7C 24 30                     mov edi, [rsp+30h]      ; round count
F3 0F 6F 13                     movdqu xmm2, [rbx]       ; whitening key
66 0F 6F C2                     movdqa xmm0, xmm2        ; dup block
66 0F 6F CA                     movdqa xmm1, xmm2
0F 57 01                        xorps xmm0, [rcx]
F3 0F 7F 01                     movdqu [rcx], xmm0       ; store first whitened block
66 0F 6F C2                     movdqa xmm0, xmm2
0F 57 0A                        xorps xmm1, [rdx]
F3 0F 7F 0A                     movdqu [rdx], xmm1
41 0F 57 00                     xorps xmm0, [r8]         ; 3rd block parallel
F3 41 0F 7F 00                  movdqu [r8], xmm0
41 0F 57 11                     xorps xmm2, [r9]         ; 4th block parallel
F3 41 0F 7F 11                  movdqu [r9], xmm2
83 FF 01 76 50                  cmp edi, 1 ; jbe +0x50   ; branch on round count
```

Four-block parallel pipeline, round-count argument in `edi`, whitening key = first dqword of round-key schedule. Twin at `FUN_1802fb4b0` is byte-identical except using `aesdec`/`aesdeclast`. Key-expand helper at `FUN_1802fb8a0` uses 3 `aeskeygenassist` with inline rotations — classic CryptoPP single-key-length routine (AES-128 only). Callers: both `FUN_1802fb610` and `FUN_1802fb4b0` have **0 Ghidra-resolved inbound references** — reached through indirect dispatch (vtable or function-pointer loaded from XOR-0xC4'd `.rdata`).

### A.5 mbedTLS AES-NI cluster — `0x180393f00..0x180394ab0`

Key-expand `FUN_180393f00` (raw `0x393300`) opens:

```asm
0F 10 0A                        movups xmm1, [rdx]       ; user key material
66 0F 3A DF C1 01               aeskeygenassist xmm0, xmm1, 1
66 0F 70 D8 FF                  pshufd xmm3, xmm0, 0xFF  ; extract rcon'd word
0F 57 D9                        xorps xmm3, xmm1
0F 11 09                        movups [rcx], xmm1       ; first round key
66 0F 73 F9 04                  pslldq xmm1, 4           ; key rotation chain
```

Exact byte sequence of **mbedtls_aesni_setkey_enc_128**. `FUN_180394110` has 8 `aeskeygenassist` = **AES-192** schedule. `FUN_1803943d0` has 14 `aeskeygenassist` with cycling `rcon` immediates = **AES-256** schedule. `FUN_180394ab0` wraps `aesimc` over the live encrypt key — **mbedtls_aesni_inverse_key**.

Encrypt/decrypt dispatcher `FUN_1803946c0` (raw `0x393AC0`) does `aesenc`/`aesdec` rounds on `xmm0` with 4-block round count, then `aesenclast`/`aesdeclast` last round. **mbedtls_aesni_crypt_ecb**.

Callers of `FUN_1803946c0` (5): `0x18036e570`, `0x18036e780`, `0x18036eac0`, `0x18036eba0`, `0x18036ecd0` — `mbedtls_aes_crypt_cbc/cfb/ofb/ctr/ecb` wrappers. `FUN_18036e570` pseudocode verified: 7-arg signature `(ctx*, mode, length, iv_off*, iv, in, out)` with 16-byte IV wrap, returning `-33 = MBEDTLS_ERR_AES_BAD_INPUT_DATA` on bad args. Exact match for **mbedtls_aes_crypt_cfb128**.

Caller of `FUN_180394ab0` (1): `0x18036f100` — the `mbedtls_aes_setkey_dec` wrapper (expand enc key, then `mbedtls_aesni_inverse_key`).

### A.6 Who uses AES?

Two separate consumers:

1. **mbedTLS stack** (`0x180393-4***` + `0x18036e-f***`) — called by libcurl (confirmed static-linked by F07 with vcpkg path leak `mbedtls\v3.6.2-bd2f1f8c2f.clean`). TLS record-layer crypto for HTTPS/WebSocket (license server, update, telemetry). AES-128/192/256-GCM and AES-CBC = default TLS 1.2/1.3 ciphersuites.

2. **CryptoPP stack** (`0x1802fb***`) — reached through indirect dispatch (no static callers). Candidate uses:
   - License blob decrypt (most likely)
   - Encrypted string table for runtime-only UNC vocabulary
   - Encrypted bytecode blob for packed Luau script fragments
   - Config file crypto (`"AUTH="` env prefix at `0x1804071DC` hints symmetric secret)

Cannot resolve exact consumer at rest (callers indirect). Dynamic trace on owner-side license-verify flow would identify it instantly.

## PART B — SHA-256 + FUN_180077b10 classification (F24)

### B.1 Verdict

**FUN_180077b10 is NOT a canonical crypto primitive.** It is a **state-init / construct-initialization routine** (likely CryptoPP cipher-context setup) with heavy SSE2 memory operations, not a cipher core. The PXOR density that caused F11 to flag it as crypto is **bulk stack buffer zeroing / SSE2 state init**.

### B.2 Function prologue (byte-cite, VA 0x180077b10, 512 B read, evidence `ev_87bd5070`)

```asm
0x180077b10: 48 89 5C 24 08           mov   [rsp+0x8], rbx
0x180077b15: 48 89 7C 24 10           mov   [rsp+0x10], rdi
0x180077b1a: 55                       push  rbp
0x180077b1b: 48 8D AC 24 50 9D FF FF  lea   rbp, [rsp-0x62B0]
0x180077b23: B8 B0 63 00 00           mov   eax, 0x63B0            ; 25520 B stack alloc
0x180077b28: E8 23 F9 35 00           call  __chkstk
0x180077b2d: 48 2B E0                 sub   rsp, rax
0x180077b30: 48 8B 05 89 71 46 00     mov   rax, [rip+0x467189]    ; __security_cookie
0x180077b37: 48 33 C4                 xor   rax, rsp                ; /GS stack guard
0x180077b3a: 48 89 85 A0 62 00 00     mov   [rbp+0x62A0], rax
```

Confirmed: `/GS` IS on. 25,520 B stack alloc = large state buffer (AES-CTR pre-computed keystream, GCM table, or cipher context + PBKDF2/scrypt derived keys).

### B.3 Inline immediate 64-bit constants loaded

| Offset | Imm64 value | Stored at |
|---|---|---|
| 0x180077b58 | `0x61F75C6F33568A88` | `[rbp+0x62B0]` cluster |
| 0x180077b68 | `0x2B59D4E848258B34` | `[rbp+0x62B8]` |
| 0x180077b78 | `0x00B3300E5139E6CF` | key area |
| 0x180077b88 | `0x2B3CA6873C76EA40` | key area |
| 0x180077bb0 | `0x837E9C006711C309` | second block |
| 0x180077bc0 | `0xB7842791B65BA5DA` | second block |
| 0x180077bd0 | `0x55D7447C345D9480` | third block |
| 0x180077be0 | `0x4E4EC9F36F179E21` | third block |

These are custom seed material. Not AES RCON, not SHA IV/K, not MD5 T, not BLAKE2 IV, not ChaCha sigma, not HMAC ipad/opad, not Poly1305 r/clamp. XOR-0xC4 decode yields nothing recognizable. Candidates: PBKDF2 salt, HKDF info, custom protocol nonce, CSPRNG seed, FIPS KAT-test input, or CryptoPP cipher-context bookkeeping.

### B.4 Discriminating constants scan — whole-binary results

| Algorithm | Plain pattern | XOR-C4 pattern | Hits |
|---|---|---|---|
| AES SBOX (`63 7C 77 7B F2 6B 6F C5`) | 0 hits | **2 hits** — `0x1803f9a60`, `0x180423220` (`.rdata`) | ✅ **AES present** |
| SHA-256 K[0..1] (`98 2F 8A 42 91 44 37 71`) | 0 | **3 hits** — `0x1803f74d0`, `0x1803f9840`, `0x18041e6d0` | ✅ **SHA-256 present** |
| SHA-256 H[0..1] (`67 E6 09 6A 85 AE 67 BB`) | 0 | **1 hit** — `0x1803f7878` | ✅ **SHA-256 IV present** |
| MD5 T[0..1] (`78 A4 6A D7 56 B7 C7 E8`) | 0 | 0 hits | ❌ **No MD5** |
| ChaCha20 sigma (`"expand 32-byte k"`) | 0 | 0 hits | ❌ **No ChaCha20** |
| MD4/MD5 IV (`01 23 45 67 89 AB CD EF`) | 0 | — | ❌ |

Evidence IDs:
- AES SBOX XOR-C4: `ev_f4c034f5`
- SHA-256 K XOR-C4: `ev_524370d4`
- SHA-256 H XOR-C4: `ev_cae0e61a`
- MD5 T XOR-C4: `ev_f46afe2d` (empty)
- ChaCha sigma XOR-C4: `ev_c681a410` (empty)

**Confirmed primitive inventory**: SHA-256, AES (likely 128/192/256 — one SBOX serves all three). No MD5, no ChaCha20, no Salsa20, no MD4.

### B.5 Phase C implication

- Clone does **not** need to port FUN_180077b10's exact bytes.
- Statically link CryptoPP (or equivalent SHA-256 + AES-128/256 impl), run a post-link XOR-0xC4 pass over the SBOX + round-constant tables in `.rdata`.
- At rest, YARA sees scrambled `.rdata` — no AES SBOX byte signature, no SHA K[] pattern. At runtime, load-time stub XOR-0xC4 decrypts before first cipher use.
- `/GS` ON, CFG OFF, /O2 — matches §2 of pivot plan.

## PART C — xxHash64 = zstd dict-ID (F29)

### C.1 TL;DR

`FUN_1801ab8c0` (tail finalizer) and `FUN_1801ab9b0` (4-lane inner loop) implement **canonical xxHash64** with seed=0, single-shot form (XXH64). They are **zstd's statically-linked content-checksum + dictionary-ID routines**, not Potassium anti-tamper. The 4-byte input hashed is a **zstd Dict_ID**, NOT file contents or self-code. **Integrity-check hypothesis for Phase C drift is FALSE** — no self-integrity path depends on xxHash64 here.

### C.2 Function identities

**FUN_1801ab8c0 — xxHash64 tail + avalanche** (VA, body `0x1801ab8c0..0x1801ab9a7`, 232 B, 9 BBs; ev_1a95e832c094306797bfa4e2eb0f11973415abdab6194eebd43abe3a67a20539)

Pseudocode exhibits exact xxHash64 constants (final mix / tail processing):
- `-0x61c8864e7a143579` = **PRIME64_1** = `0x9E3779B185EBCA87`
- `-0x3d4d51c2d82b14b1` = **PRIME64_2** = `0xC2B2AE3D27D4EB4F`
- `0x165667b19e3779f9` = **PRIME64_3**
- `0x85ebca77c2b2ae63` = **PRIME64_4**
- `0x27d4eb2f165667c5` = **PRIME64_5**

Shape: while(len>=8) { mix 8B stripe }; if (len>=4) { mix 4B }; for each remaining byte { mix 1B }; avalanche shift-xor finalize. **Canonical XXH64_finalize tail, verbatim**.

**FUN_1801ab9b0 — xxHash64 4-lane inner loop (XXH64 entry)** (VA, 400 B, 6 BBs)

Terminal tail-call to `FUN_1801ab8c0` at `0x1801abb3b`. Prologue initializes four lane accumulators with xxHash64 seed=0 canonical state:
- lane1 = `0x60EA27EEADC0B5D6` (PRIME64_1 + PRIME64_2)
- lane2 = `0xC2B2AE3D27D4EB4F` (PRIME64_2)
- lane3 = `0` (implicit)
- lane4 = `0x61C8864E7A143579` (-PRIME64_1 as unsigned)

Short-path (< 0x20 bytes) skips lane fold → straight to tail with seed `PRIME64_5`. **Canonical XXH64(data, len, seed=0) entry**.

### C.3 Callers — ONE real caller

Direct call xrefs (ev_e3043dddd468f346b1368cb7eac70430060b31c461bbdbbab151b07271db1c82):

| From | Context |
|---|---|
| `0x1801e9037` | inside `FUN_1801e8fe0` — HIT |
| `0x18050534c` | `.pdata` — RUNTIME_FUNCTION entry (not a call site) |

**Only ONE real caller**: `FUN_1801e8fe0`.

**FUN_1801e8fe0 — dict-ID hashtable lookup** (VA, 224 B, 13 BBs):
- Read 4-byte key `iVar1 = *(int*)(param_1 + 0x7504)`
- Call `FUN_1801ab9b0(&iVar1, 4)` — **xxHash64 of 4 bytes**
- Bucket index = hash & (bucket_count - 1), linear probe, match predicate `entry[+0x6ab4] == iVar1`
- On match: write `param_1 + 0x75F0 = entry`, `+0x75F8 = key`, `+0x7600 = 0xFFFFFFFF`

Classic power-of-2 hashtable bucket lookup by 4-byte key.

**FUN_1801e9360 — streaming reset / init** (VA, 289 B, 15 BBs): initializes an **xxHash64 streaming state struct** at `param_1 + 0x7538..0x7588`:
- `+0x7540 = 0x60EA27EEADC0B5D6` (lane1)
- `+0x7548 = 0xC2B2AE3D27D4EB4F` (lane2)
- `+0x7558 = 0x61C8864E7A143579` (lane4)
- lane3 stays 0

Calls `FUN_1801e90c0(param_1 + 0x74e8, ...)` first — the data-chunk consumer.

### C.4 Input identity — zstd confirmed

`search_bytes` for `28 B5 2F FD` (zstd frame magic `ZSTD_MAGICNUMBER = 0xFD2FB528`) returns **3 hits, all inside FUN_1801e90c0** (ev_a0e9e90d09dd1721743cfa67a183131daa3477f4c8ba1ff42a35b22d2f51ddce):

| Hit VA | File offset | Procedure |
|---|---|---|
| `0x1801e9122` | 2000162 | FUN_1801e90c0 |
| `0x1801e913e` | 2000190 | FUN_1801e90c0 |
| `0x1801e9188` | 2000264 | FUN_1801e90c0 |

`FUN_1801e90c0` (entry `0x1801e90c0..0x1801e9356`, 663 B, 47 BBs) is **zstd's streaming frame-header decoder** — reads 4 bytes from input, compares against zstd magic 3 times (frame magic, skippable-frame variants, dictionary magic).

Combined with: FUN_1801e8fe0 hashing a 4-byte int at `+0x7504`, state struct at `+0x7538..0x7588` matching zstd's `ZSTD_DCtx.xxh64State` layout, hashtable lookup matching **zstd dictionary pool** (`ZSTD_DDictHashSet`).

**Identity**: xxHash64 called to **hash a zstd Dictionary_ID** (the 4-byte `Dict_ID` field read from a zstd frame header). Bucket predicate `entry[+0x6ab4] == iVar1` is the zstd `DDict->dictID` comparison during dictionary selection.

**Potassium statically links zstd.** Matches F07 finding of mbedTLS + libcurl static linkage — standard zstd dep typically ships together.

### C.5 What is NOT xxHashed

- **Not** Potassium's own code bytes (no `.text` region hashing)
- **Not** any file content via `CreateFileW` / `ReadFile`
- **Not** any memory region via `VirtualQuery` / `MEMORY_BASIC_INFORMATION`
- **Not** imported API addresses / IAT slots
- **Not** host process state (no xref from HOST-pointer-passing site)
- **Not** a session / license / handshake nonce

**Integrity-check hypothesis REFUTED.** Dropping xxHash64 (or not matching zstd behavior) from CorvusExec's Phase C runtime does NOT trigger any Potassium-side integrity failure.

**Caveat**: if Phase C ever adds a zstd-decompression consumer for Potassium-produced streams, it must statically link an xxHash64 or disable content-checksum; otherwise zstd frame validation rejects streams with `Content_Checksum_flag=1`. Self-interop concern, not anti-tamper.

## PART D — FP + Luau TValue tag inject (F94)

### D.1 IEEE-754 double singletons

| Constant | Hex | Hits | First 10 raw offsets |
|---|---|---|---|
| +Inf (0x7FF0000000000000) | `00 00 00 00 00 00 F0 7F` | **1** | `0x16212B` |
| -0.0 / sign mask (0x8000000000000000) | `00 00 00 00 00 00 00 80` | 50+ | `0x0B7F26`, `0x0B811D`, `0x0E6784`, `0x0E7970`, `0x0FB42A`, `0x10CDBA`, `0x1129E1`, `0x11BD85`, `0x129D5D`, `0x14A6E9` |
| DBL_MAX (0x7FEFFFFFFFFFFFFF) | `FF FF FF FF FF FF EF 7F` | **0** | — |
| qNaN (0x7FF7FFFFFFFFFFFF) | `FF FF FF FF FF FF F7 7F` | **0** | — |
| DBL_EPSILON (0x3CB0000000000000) | `00 00 00 00 00 00 B0 3C` | **0** | — |
| 2^53 (0x4340000000000000) — Luau int-exact threshold | `00 00 00 00 00 00 40 43` | **0** | — |
| Pi 0x400921FB54442D18 | `18 2D 44 54 FB 21 09 40` | **1** | `0x1620D7` |
| E 0x4005BF0A8B145769 | `69 57 14 8B 0A BF 05 40` | **1** | `0x1621B0` |

Key take: only ONE +Inf constant in `.rdata`. Pi + E colocated at `0x1620D7`/`0x1621B0` — classic MSVC math-constant block (CRT or Luau's `math` table init). DBL_MAX, qNaN, DBL_EPSILON, 2^53 **absent as literal 8-byte stores** — if Luau uses them (it does), they are computed at runtime (bit-OR of parts) or in XOR-0xC4 encrypted `.rdata`.

### D.2 SSE mask constants

| Mask | Bytes | Hits | Note |
|---|---|---|---|
| Sign mask lo32 (0x80000000) | `00 00 00 80` | 20+ | spread across header (0x148, 0x1ED, 0x44D) → likely section-char flags, NOT masks |
| Abs mask lo32 (0x7FFFFFFF) | `FF FF FF 7F` | 20+ | first cluster `0x92F17..0x978FE` ← `.text` or `.rdata` boundary |
| SSE 128-bit sign-x4 | `00 00 00 80` × 4 | **0** | no 16-byte aligned xmm sign masks |

Potassium does NOT keep a 16-byte-aligned sign-mask constant for `xorps xmm,[mem]` abs/neg idiom. FP abs/neg uses `andps imm` via `pand xmm,xmm` with runtime-built mask, or Luau uses `fabs`/`fneg` via libm.

### D.3 movsd rip-relative patterns

| Pattern | Hits | First 10 raw offsets |
|---|---|---|
| `F2 0F 10 05` (movsd xmm0, [rip+?]) | 24 | `0xE689E, 0xFAC86, 0x123937, 0x131202, 0x177038, 0x177C55, 0x179CDC, 0x17C8C5, 0x18CCD1, 0x198DA2` |

24 rip-relative double loads from `.text`. Each `[rip+disp32]` resolves to a `.rdata` double constant. Phase C emits these naturally via MSVC — no special handling.

### D.4 Luau TValue tag inject — full cross-register sweep (239 sites)

Luau TValue = 16 bytes: `Value value` (8B) at +0 + `int tt` (4B) at +8 + `int extra[1]` (4B) at +12. Tag inject = `mov dword ptr [reg+8], <tag>`.

| Register | TNIL(0) | TBOOL(1) | TLUD(2) | TNUM(3) | TVEC(4) | TSTR(5) | TTBL(6) | TFUN(7) | TUSD(8) | TTHR(9) | TPRO(10) | TUPV(11) | TDK(12) | Σ |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `[rax+8]` | **25** | 9 | 2 | 1 | 2 | 1 | 2 | 1 | 3 | 1 | – | – | – | 47 |
| `[rbx+8]` | 14 | **24** | **10** | 4 | 1 | 2 | 1 | 2 | 2 | 2 | **3** | **3** | **3** | 71 |
| `[rcx+8]` | 17 | 8 | – | – | – | – | 1 | – | – | – | – | – | – | 26 |
| `[rdx+8]` | 7 | – | – | – | – | – | – | – | – | – | – | – | – | 7 |
| `[rbp+8]` | 3 | – | – | – | – | – | – | – | – | – | – | – | – | 3 |
| `[rsi+8]` | 16 | 6 | 2 | 1 | 1 | 1 | 1 | 1 | – | – | – | – | – | 29 |
| `[rdi+8]` | **24** | **14** | 4 | 1 | 1 | 2 | 1 | 2 | 1 | **6** | – | – | – | 56 |
| **Σ tag** | **106** | **61** | **18** | **7** | **5** | **6** | **6** | **6** | **6** | **9** | **3** | **3** | **3** | **239** |

Hot shapes:
- `[rbx+8] = TBOOL/TLUD/TPROTO/TUPVAL/TDEADKEY` — rbx is the "GC-object sweep/mark pointer" classic position; MSVC picks rbx for long-lived TValue cursor across loops.
- `[rax+8] = TNIL (25)`, `[rdi+8] = TNIL (24)`, `[rcx+8] = TNIL (17)`, `[rsi+8] = TNIL (16)` — `setnilvalue()` inlined everywhere; TNIL is the most-written tag (**106 hits**, 44% of all inject sites).
- `[rdi+8] = TTHREAD (6)` — thread setup / `lua_newthread` call sites use rdi as the thread L.
- **TNUMBER inject sparse** (7 total): consistent with Luau release-build pattern where numbers via `setnvalue()` use `movsd [L],xmm; mov [L+8], LUA_TNUMBER` and MSVC often merges tag-write into movsd TValue write (16B movdqu/movdqa).

**Phase C implication:** TValue tag-byte constant matches canonical Luau. Clone using Luau's public header `lua.h` tag enum byte-matches Potassium's inject sequences exactly. No obfuscation applied to tag values at rest.

### D.5 Movsd/movdqa write patterns (TValue stores)

| Opcode | Meaning | Hits |
|---|---|---|
| `F2 0F 11 ??` | movsd [mem], xmm | 50+ |
| `66 0F 7F ??` | movdqa [mem], xmm (16B TValue store) | 50+ |
| `F3 0F 7F ??` | movdqu [mem], xmm (unaligned TValue) | 50+ |

All three abundant. Consistent with Luau TValue copy via 16B SSE stores + double writes. Posture = MSVC-default SSE codegen.

### D.6 Phase C actions (FP side)

- Clone compiles plain Luau VM wiring with MSVC → tag inject sequences byte-match automatically.
- No xmm sign-mask table needed in `.rdata` (Potassium doesn't keep one).
- `+Inf` singleton + π + e cluster at raw `0x1620D7`+`0x1621B0` is a `.rdata` fingerprint — Luau `math` table init. Clone using libm / Luau's `math.pi`/`math.huge` produces same fingerprint automatically.
- DBL_MAX, DBL_EPSILON, 2^53 absence means Potassium strips `math.huge = 1/0`-style constant folding or keeps them in XOR-C4'd `.rdata`. Byte-cite in F07 `.rdata` XOR-C4 pattern scan (24.6% 0xC4) — plausible they're encrypted, decrypted at load.

**Action: none.** MSVC default FP codegen replicates Potassium's FP fingerprint.

### D.7 What was NOT found (byte-cite negative)

- Zero `movapd` xmm,xmm with 16-byte-aligned sign masks
- Zero `rsqrtss`/`rsqrtps` fast-recip (not using approximation)
- Zero `pcmpeqq xmm,xmm`/`psllq` idiom for runtime sign-mask build
- Zero `mov qword ptr [X], 0x7FEFFFFFFFFFFFFF` (DBL_MAX literal)

If Potassium needs DBL_MAX at runtime, it's either in XOR-0xC4 `.rdata`, synthesized via bit construction (`mov rax, 0x7FE; shl rax, 52; or rax, imm32`), or reaches it via libm.

## Cross-fork references

- F07 (XOR-C4 pattern): byte-cited mbedTLS + libcurl static linkage. This doc adds AES opcode anatomy + SHA-256 constant byte-cites + zstd static linkage.
- F15 (Luau constants): confirmed FNV-1a + xxHash present, no Luau VM embed. Consistent — xxHash is zstd's, FNV-1a is Potassium's own hashset primitive (see `fnv-hashset-primitive.md`).
- F16 (vtable candidates): CryptoPP's `AdvancedProcessBlocks` vtable (resolves to `FUN_1802fb610`/`4b0`) is one of F16's 360 decoded ≥3-slot pointer runs.
- F19 (Windows API fingerprint): zero `BCrypt*` / `CNG` API calls at rest — Potassium rolls own AES, does not delegate to CNG.
- F11 (IAT lazy resolver body): concluded FUN_180077b10 is "crypto/hash (SHA/AES/ChaCha-shaped density), not IMPORT decryptor". F24 refines: SHA-256 + AES present, no ChaCha20, FUN_180077b10 itself = state-init, not cipher core.
- F13 (xref map): flagged `0x180365890` as possible IAT/string decryptor — zstd's xxHash is **not** that; the decryptor is separate.

## Byte-cite evidence IDs

**AES (F108):**
- `ev_06419935b47b…` (aesdec), `ev_e0e26af6eda8…` (aesenc), `ev_1d500e7cda93…` (aesenclast), `ev_3677151a6fb0…` (aesdeclast), `ev_64ade21f9142…` (aeskeygenassist), `ev_cdf1435208fd…` (aesimc)
- `ev_8785f655f8ff…` + `ev_d91f9d9b00b3…` + `ev_8ed3475363…` (callers)
- `ev_7a1160ae7e…` (FUN_18036e570 pseudo-code)

**F24:** `ev_87bd5070` (procedure read), `ev_c749115d` (inline constant hit), `ev_f4c034f5` (AES SBOX XOR-C4), `ev_524370d4` (SHA-256 K), `ev_cae0e61a` (SHA-256 H), `ev_f46afe2d` (MD5 T empty), `ev_c681a410` (ChaCha sigma empty)

**xxHash64 (F29):**
- `ev_1a95e832c094306797bfa4e2eb0f11973415abdab6194eebd43abe3a67a20539` — procedure_info 0x1801ab8c0
- `ev_2e3bd0c9db86e26c567a0ce2a93807ebc8730613425d3017b6702939b3ac8f86` — pseudo-code
- `ev_1edd3e7bad71043880807e6f8210125534eed2b8ae52f8a6da816d5defa88bb6` — procedure_info 0x1801ab9b0
- `ev_42452a14da5f97008427c9daceaca9ac108b577c215c99be63c683ee4eba50d1` — pseudo-code
- `ev_9420fe359605d5f8315b270ab06d01591c88b63d81a7701f923c79ba8522b54d` — procedure_info 0x1801e8fe0
- `ev_305d7ad70a045f6cc7dfe8ae04f93e667029924dcfd76f0c2acf380ce8fc80e0` — pseudo-code
- `ev_48c04bdd89ecdee09228b75ba4dabefa42e63599cea59dff14957cac4112b2eb` — procedure_info 0x1801e9360
- `ev_5a6826a5c816cbdfe1659924584d2adbe8b1ae43270fa70049bee1ab3d1b64c5` — pseudo-code
- `ev_e3043dddd468f346b1368cb7eac70430060b31c461bbdbbab151b07271db1c82` — find_xrefs_to_name
- `ev_a0e9e90d09dd1721743cfa67a183131daa3477f4c8ba1ff42a35b22d2f51ddce` — search_bytes zstd magic
- `ev_caf16c044eb474b4ae8de9b3fcb53ea58335cd63bde69e51c9bf91297df85937` — procedure_info 0x1801e90c0

Binary closed. No commits.
