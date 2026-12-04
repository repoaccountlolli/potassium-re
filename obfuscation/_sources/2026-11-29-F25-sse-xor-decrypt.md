---
fork: F25
date: 2026-11-29
target: FUN_180365890 — "SSE XOR-decrypt" (IAT/string decryptor candidate per F13)
binary: Potassium.dll (SHA256 e3a3338...)
provider: Ghidra 12.1.4 via REA
status: COMPLETE
---

# F25 — FUN_180365890: NOT the XOR-C4 decryptor

## TL;DR

**Negative result.** FUN_180365890 is `memxor3(dst, src_a, src_b, len)` — a **3-operand buffer XOR primitive** used by block-cipher chaining modes (CBC/CFB/CTR), **not** the XOR-0xC4 `.rdata` runtime decryptor F11 was looking for. No fixed key, no 0xC4 constant, both operand sources are buffers. It's part of the statically-linked crypto library (mbedTLS / CryptoPP) confirmed by F07.

## 1. Signature (byte-cited)

`procedure_info` ev_4ec26845: entrypoint `0x180365890`, length 439, 21 basic blocks, contiguous.

Decompiled signature (ev_898eaab9): `void FUN_180365890(longlong dst, longlong src_a, ulonglong *src_b, ulonglong len)`

Semantics: `for i in 0..len: dst[i] = src_a[i] ^ src_b[i]`

## 2. Key bytes proving the 3-operand shape

Assembly (ev_c1b96a43) — scalar fast-path, `0x1803658c0..0x1803658da`:

```
0x1803658c0: MOV RCX, qword ptr [RDX + R10*0x1]   ; RCX = src_a[i]
0x1803658c4: ADD RAX, 0x8
0x1803658c8: XOR RCX, qword ptr [R10]              ; RCX ^= src_b[i]
0x1803658cb: MOV qword ptr [RDI + R10*0x1], RCX    ; dst[i] = RCX
```

SIMD unroll `0x180365970..0x1803659ca` (64-byte chunk × 4 lanes):

```
0x180365970: MOVDQU XMM0, [RCX-0x10]               ; XMM0 = src_b[j]
0x180365979: MOVDQU XMM1, [RDX+RCX-0x10]           ; XMM1 = src_a[j]
0x18036597f: MOVDQU XMM2, [RCX+RDX]                ; XMM2 = src_a[j+1]
0x180365988: XORPS   XMM1, XMM0                    ; XMM1 ^= src_b[j]
0x18036598b: MOVDQU XMM0, [RCX-0x40]               ; XMM0 = src_b[j+1]
0x180365990: MOVDQU [RDI+RCX-0x50], XMM1           ; dst[j] = XMM1
0x180365996: XORPS   XMM2, XMM0                    ; XMM2 ^= src_b[j+1]
...  (repeated × 4, total 64 bytes per iter)
0x1803659c7: CMP RAX, R14
0x1803659ca: JC 0x180365970                        ; loop
```

**No PXOR against an immediate. No `34 C4` opcode anywhere. No `pxor xmm, [rip+const]`. Both operands come from memory via registers, no constant key is loaded.** This refutes "SSE XOR-C4 decryptor" hypothesis categorically.

MOVQ 8-byte tail at `0x1803659f0..0x180365a04`:
```
0x1803659f0: MOVQ XMM1, [RCX+RDX]
0x1803659f9: MOVQ XMM0, [RCX]
0x180365a01: XORPS XMM1, XMM0
0x180365a04: MOVQ [RCX+R10-0x8], XMM1
```

Byte-tail `0x180365a22..0x180365a34`:
```
0x180365a22: MOVZX EAX, byte ptr [RCX + R11*0x1]
0x180365a27: XOR AL, byte ptr [RCX]
0x180365a29: MOV byte ptr [RCX + RBX*0x1], AL
```

Classic memxor3 three-way load/XOR/store scheme. Not a decryptor — a combiner.

## 3. All 19 callers (ev_f09aea9a)

`0x180365320, 0x18036d9f0, 0x18036e440, 0x18036ecd0, 0x180385e90, 0x180399d10, 0x180399de0, 0x18039a3e0, 0x18039a670, 0x18039a970, 0x18039ac80, 0x18039af70, 0x18039b4a0, 0x18039b7b0, 0x18039bfc0, 0x18039c320, 0x18039d3c0, 0x1803aac70, 0x1803ab900`

Tight cluster at `0x18039xxxx` = crypto cipher-modes module.

## 4. Caller #1 — FUN_180365320 (AES-CTR counter-mode block)

Pseudocode ev_4f1a7015. Key features:

- Guards with SecurityCookie `DAT_1804decc0` on entry (confirms /GS ON — F13 §1).
- Big-endian 128-bit counter increment at `iVar1=3; uVar2>>24|..<<24 +1 reswap` — classical AES-CTR counter block arithmetic.
- `FUN_18036eac0(param_1+10, 1, param_1, puVar3)` = AES single-block encrypt of counter → keystream.
- **`FUN_180365890(&local_68, &local_68, param_2, 0x30)`** — XOR 0x30 bytes of plaintext against 48 bytes of keystream (3× AES-128 blocks).
- Follow-up `FUN_18036f3d0(param_1+10, &local_68, 0x100)` = GCM/HMAC tag absorb.

Semantics: `plaintext = ciphertext XOR AES_ENC_k(counter)` — AES-CTR or AES-GCM payload decrypt. **memxor3 is the CTR-mode XOR step.**

## 5. Caller #2 — FUN_180399d10 (CBC/CFB chaining dispatcher)

Pseudocode ev_03e79a19. Key shape:

```c
FUN_1803988e0(state, state+0x180, 0x10, in_block, &tmp);     // block encrypt(16B)
if (state[0x1a0] == 0) FUN_180365890(buf, buf, iv_or_prev, len);   // branch A
FUN_180365890(out, in_block + offset);                       // chain-xor
if (state[0x1a0] == 1) FUN_180365890(buf, buf, out, len);          // branch B
```

`state[0x1a0]` is a mode flag: 0 = decrypt (XOR AFTER block-decrypt with prev-ciphertext), 1 = encrypt (XOR BEFORE block-encrypt with prev-ciphertext). This is textbook **CBC/CFB mode dispatcher**. memxor3 is the chain operation.

## 6. Identity verdict

| Property | XOR-C4 `.rdata` decryptor (F11 hypothesis) | FUN_180365890 (observed) |
|---|---|---|
| Fixed key byte | `0xC4` | none (no constants loaded) |
| Operand count | 2 (buf + const) | 3 (buf_a + buf_b → buf_dst) |
| Typical caller | one post-link decrypt stub near DllMain | 19 callers, all in crypto cluster `0x18039xxxx` |
| XOR pattern against | immediate | second buffer |
| Invoked length | fixed/known (.rdata size) | variable (per call) |
| SIMD key broadcast | `pxor xmm, [rip+cst]` or shuffled key | `XORPS xmm, xmm` (reg-reg) |
| Containing library signature | post-link custom stub | mbedTLS/CryptoPP `mbedtls_xor` / `CryptoPP::xorbuf` |

**Match class**: `mbedtls_xor` from mbedTLS (static-linked per F07 vcpkg path `v3.6.2-bd2f1f8c2f.clean`), or `xorbuf` from CryptoPP. The 3-operand signature + CBC/CTR caller shape + mbedTLS static-link evidence pins it to the former.

**NOT** the XOR-C4 decryptor F11 was searching for.

## 7. End-to-end trace (one invocation)

Call: FUN_180365320 → FUN_180365890 @ `0x180365398` (approx — inside FUN_180365320 body).

- `src_a` = `&local_68` (48-byte scratch on stack, receives AES-CTR keystream bytes)
- `src_b` = `param_2` (caller-supplied ciphertext buffer, 48 bytes)
- `dst` = `&local_68` (overwrite scratch with plaintext in-place)
- `len` = `0x30` (48 bytes = 3 AES-128 blocks)

Result: scratch[0..47] = keystream[0..47] XOR ciphertext[0..47] = plaintext. Then plaintext is fed to GCM/HMAC absorber `FUN_18036f3d0`. This is AES-GCM / AES-CTR+HMAC payload decryption — WebSocket TLS record decrypt or AuthN token decrypt, consistent with F07's ix WebSocket + OpenSSL/BoringSSL static-link evidence.

## 8. Phase C implication

- The XOR-0xC4 `.rdata` decryptor DOES NOT live in Potassium's `.text` under this VA. F11's conclusion stands: resolver/decryptor must live in `loader.exe` (external manual-mapper).
- Potassium carries a full mbedTLS crypto stack with hand-vectorized primitives — our clone does NOT need to reproduce these (CBC/CTR via mbedTLS link-in is byte-comparable).
- The 19 callers of memxor3 form a tight cluster `0x180399xxx..0x1803abxxx` ≈ 50KB = crypto cipher-modes module footprint. Phase C can either (a) link mbedTLS-3.6.2 the same way or (b) omit and skip WebSocket/crypto UNC surface for the hello-world milestone.

## 9. Related byte-cited findings cross-references

- F07: `.rdata` XOR-0xC4-only, 24.6% 0xC4 bytes, vcpkg path `v3.6.2-bd2f1f8c2f.clean` = **mbedTLS v3.6.2 static-linked** (consistent with this fork's crypto-module identification)
- F11: no XOR-C4 loop in `.text` — consistent with this fork (FUN_180365890 is crypto-mode combiner, not post-link decryptor)
- F13: labeled `0x180365890` "SSE XOR-decrypt" with 12 refs (observed 19 here from ev_f09aea9a — F13 likely counted outgoing edges only, not full `procedure_callers` reverse index)
- F15: FNV-1a + xxHash64 primes confirm this is a full crypto library embed — this fork identifies one of the symmetric-cipher primitives inside it.

Binary closed.
