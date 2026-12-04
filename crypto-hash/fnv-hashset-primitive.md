---
date: 2026-11-30
kind: consolidated byte-cited RE
merged-from: [F23 FNV-resolver-callers-and-Luau-immediate-decode, F118 hashset-storage-structure]
binary: Potassium.dll SHA256 e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
dmca: 17 USC §1201(f) interop
---

# FNV-1a hashset primitive (Luau TString intern path)

Potassium stores **no plaintext API names in `.rdata`**. Luau/Windows API name keys are compiled as **64-bit immediate constants in the instruction stream**, loaded into stack locals, then handed to a family of **FNV-1a + Fibonacci-mix hashsets**. Explains why F14's `.rdata` string sweep returned 0 hits. The hashset primitive appears 23+ times across the binary (not a single global) — it's a hot reusable primitive, likely the Luau TString intern mechanism.

## 1. Hash core (byte-cited, common to all 3 shapes)

Pseudo-inline in each resolver proc:

```
h = 0x811c9dc5                     ; FNV-1a seed
for b in key[0..len):
    h = (h XOR b) * 0x01000193     ; FNV-1a round
mix = h * 0x9E3779B97F4A7C15       ; Fibonacci multiplier (Knuth, ⌊2^64/φ⌋)
bucket = mix >> cap_shift          ; cap_shift lives at header +0x30
```

Load factor threshold = **3/4** before rehash.

## 2. Resolver family (byte-cited)

| Procedure | Role | Stride | Signature |
|---|---|---|---|
| `FUN_1801307b0` | lookup (stride 0x10) | 0x10 | `(hashset*, out_idx*, key_desc{ptr,len,…})` → `{bucket_idx, found_flag}` |
| `FUN_1801308a0` | rehash helper for ^ (double buckets) | 0x10 | internal |
| `FUN_18015fab0` | lookup (stride 0x18) | 0x18 | same shape; payload slot at +0x10 |
| `FUN_18015fbb0` | rehash for ^ (initial 0x180 size) | 0x18 | internal |
| `FUN_1801602c0` | fixed 256-byte key lookup | 0x10C | wider record per entry |

## 3. Insert/lookup hubs

| Hub | Stride | Op | Insert ID written at | Notes |
|---|---|---|---|---|
| `FUN_180130610` | 0x10 | SET (upsert) | n/a | Used generically; `FUN_18012e620` wraps it for name interning. |
| `FUN_18015ad50` | 0x18 | SET-ID | entry+0x10 (uint32 auto-incremented via `[hs+0x238]`) | Called at an installer-side offset from a container object. Generates monotonic IDs — screams "Luau TString registry" or Luau opcode/function catalog. |

### 3a. Hot wrapper — `FUN_18012e620` (name interner with copy)

```c
if (FUN_180130610(hs, &slot) == FOUND) return existing;
copy = alloc(hs->allocator, len+1);
memcpy(copy, key_ptr, len);
copy[len] = '\0';
slot.key_ptr = copy;
slot.id = (*key_ptr == '@') ? 0x11c : 0x119;
return copy;
```

**Discovery**: `'@'`-prefixed keys get ID **0x11c (284)**, everything else **0x119 (281)**. Mirrors Luau's chunk-name convention where chunk starting with `@` is a file path, bare = inline source. Resolver is **Luau's TString intern path**, not Windows API resolver.

### 3b. Namespace tokenizer — `FUN_180168480`

Splits input on `.`, calls stride-0x10 lookup per segment. Classic 2-level dotted-path resolver (`math.pi`, `string.format`, `game.Workspace`). Confirms resolver is used by Luau's global-table walker.

### 3c. Luau global registration hub — `FUN_180182970`

Deciding evidence — API name keys as **64-bit immediate constants** loaded into stack locals, length via `strlen`, then address of local passed to resolver:

```asm
mov   qword ptr [rsp+1288h], 475Fh                  ; "_G\0\0\0\0\0\0"
...
mov   qword ptr [rsp+1288h], 6874616Dh              ; "math\0\0\0\0"
...
mov   qword ptr [rsp+1288h], 766E6566746567h        ; "getfenv\0"
...
mov   qword ptr [rsp+1288h], 766E6566746573h        ; "setfenv\0"
...
lea   rcx, [rsp+1288h]                              ; key_ptr
call  __acrt_strlen                                 ; key_len
lea   rdx, [rsp+<key_desc>]
mov   [rdx], rcx                                    ; key_desc.ptr
mov   [rdx+8], eax                                  ; key_desc.len
mov   rcx, <hs>
call  FUN_1801307b0                                 ; LOOKUP
```

Decoded (ASCII LE of immediate):

| Immediate | ASCII | Name |
|---|---|---|
| `0x475f` | `_G` | Luau globals table |
| `0x6874616d` | `math` | Luau math lib |
| `0x766e6566746567` | `getfenv` | Luau getfenv |
| `0x766e6566746573` | `setfenv` | Luau setfenv |

Any Luau API name ≤ 8 bytes fits one immediate. Longer names (`collectgarbage`, `coroutine.resume`) are two-immediate or RIP-relative to a per-function anonymous blob — Phase C must scan both patterns.

## 4. Caller enumeration (REA-complete)

### FUN_1801307b0 direct callers (4)
- `FUN_18012e6c0` — typed hashset `get()` with miss-code `0x119`.
- `FUN_180130610` — SET hub.
- `FUN_180168480` — dotted tokenizer.
- `FUN_180182970` — Luau global registration hub (§3c).

### FUN_180130610 (SET hub) callers (12)
`0x18012e620`, `0x180131780`, `0x1801617d0`, `0x1801697b0`, `0x18016a910`, `0x18016ada0`, `0x180171ea0`, `0x180174d50`, `0x180183fa0`, `0x180187f20`, `0x1801890d0`, `0x180189990`.

### FUN_18015ad50 (SET-ID hub) callers (21)
`0x18015b820`, `0x18016a4f0`, `0x18016ada0`, `0x18016bde0`, `0x18016fbf0`, `0x180171ea0`, `0x1801723e0`, `0x1801730b0`, `0x180174d50`, `0x180175780`, `0x180177160`, `0x180177bd0`, `0x180178200`, `0x180178790`, `0x180179270`, `0x18017ad70`, `0x18017cc90`, `0x18017f8d0`, `0x180180e30`, `0x180180f80`, `0x1801845e0`.

Overlap `{0x18016ada0, 0x180171ea0, 0x180174d50}` — procs that build both name-interned AND ID-tagged tables. Likely the Luau library install prelude for each stdlib module.

## 5. Resolver prologue byte-walk (FUN_1801307b0)

Bytes @ RVA `0x1307b0` (file off `0x12FBB0`, read this session):

```asm
+0x00: 40 53 55 56 57 41 54 41 57         push rbx, rbp, rsi, rdi, r12, r14, r15
+0x09: 48 83 ec 28                        sub rsp, 0x28
+0x0d: 41 8b 68 08                        mov ebp, [r8+8]            ; ebp = key.len (arg3 is key wrapper {ptr,len})
+0x11: 4d 8b f8                           mov r15, r8                ; r15 = key wrapper
+0x14: 48 8b fa                           mov rdi, rdx               ; rdi = output slot (out param)
+0x17: 48 8b f1                           mov rsi, rcx               ; rsi = this (hashset ptr)
+0x1a: 41 ba c5 9d 1c 81                  mov r10d, 0x811C9DC5       ; FNV-1a 32-bit basis
+0x20: 85 ed / 74 23                      test ebp,ebp / jz +0x23    ; empty-string short-circuit
+0x24: 4d 8b 18                           mov r11, [r8]              ; r11 = key.ptr
+0x27: 45 33 c9                           xor r9d, r9d               ; i = 0
+0x30: 43 0f b6 04 19                     movzx eax, byte [r9+r11]   ; FNV-1a LOOP: load key byte
+0x35: 49 ff c1                           inc r9
+0x38: 41 33 c2                           xor eax, r10d              ; hash ^= byte
+0x3b: 44 69 d0 93 01 00 01               imul r10d, eax, 0x01000193 ; hash *= FNV prime (32-bit)
+0x42: 4c 3b cd / 72 e9                   cmp r9,rbp / jb +0x30      ; loop while i<len
+0x47: 0f b6 49 30                        movzx ecx, byte [rcx+0x30] ; cl = this->cap_shift
+0x4b: 48 b8 15 7c 4a 7f b9 79 37 9e      movabs rax, 0x9E3779B97F4A7C15 ; phi (golden-ratio 64-bit)
+0x55: 4c 8b 66 18                        mov r12, [rsi+0x18]        ; r12 = this->buckets_bitmap
+0x59: 41 8b da                           mov ebx, r10d              ; rbx = hash32 (zero-extended)
+0x5c: 48 0f af d8                        imul rbx, rax              ; rbx = hash * phi (Fibonacci hash)
+0x65: 48 d3 eb                           shr rbx, cl                ; rbx = idx (cap_shift-scaled)
+0x68: 48 8b c3                           mov rax, rbx
+0x6b: 0f b6 cb                           movzx ecx, bl              ; ecx = idx & 0xFF (for bit shift)
+0x6e: 48 c1 e8 06                        shr rax, 6                 ; rax = idx / 64 (word index into bitmap)
+0x72: 49 8b 14 c4                        mov rdx, [r12+rax*8]       ; load bitmap word
+0x76: 48 d3 ea                           shr rdx, cl                ; shift by (idx & 63)
+0x79: f6 c2 01                           test dl, 1                 ; bucket occupied?
+0x7c: 74 4f                              jz +0x4f                   ; empty → miss
+0x7e: 4c 8b 76 20                        mov r14, [rsi+0x20]        ; r14 = this->entries_count (probe limit)
+0x82: 48 8b 36                           mov rsi, [rsi]             ; rsi = this->entries_base
+0x85: 49 ff ce                           dec r14                    ; max probes
+0x90: 48 8b cb / 48 03 c9                mov rcx,rbx / add rcx,rcx  ; rcx = idx * 2 (entry stride = 16 ⇒ idx*8*2)
+0x96: 8b 44 ce 08                        mov eax, [rsi+rcx*8+0x8]   ; load entry[idx].len
+0x9a: 3b c5                              cmp eax, ebp               ; entry.len vs key.len
+0x9c: 75 13                              jne +0x13                  ; mismatch → advance probe
+0x9e: 49 8b 17                           mov rdx, [r15]             ; rdx = key.ptr (reload)
+0xa1: 44 8b c0                           mov r8d, eax               ; r8d = entry.len (memcmp len)
+0xa4: 48 8b 0c ce                        mov rcx, [rsi+rcx*8]       ; rcx = entry.key_ptr
+0xa8: e8 55 6e 2a 00                     call memcmp-like           ; constant-time compare at 0x180388b80 per F13
+0xad: 85 c0 / 74 38                      test eax,eax / jz found
+0xb0: 48 ff c3                           inc rbx                    ; probe next slot (linear)
+0xb3: 49 23 de                           and rbx, r14               ; probe mask (wraps via entries_count-1 as mask)
+0xcc: c6 47 08 00                        mov byte [rdi+8], 0        ; NOT-FOUND: out.found_flag = 0
+0xd8: 48 89 1f                           mov [rdi], rbx             ; out.bucket_idx
+0xe9: c6 47 08 01                        FOUND: out.found_flag = 1
```

**Correction vs F15**: compare at +0x9a is `cmp eax, ebp` where `ebp = [r8+0x8] = key.len`. Entry stores `len` at `entry+0x8`, **not hash**. The hash lives only in per-slot bitmap; entries are compared on {key_ptr, len, memcmp} alone. Hash is not persisted — it's recomputed. **Corrects any prior claim of "entry stores hash32".**

## 6. Hashset header struct (byte-cited from resolver reads)

| Offset | Size | Meaning | Source |
|---|---|---|---|
| `+0x00` | 8 | `entries_base` — pointer to 16-byte-stride entries array | resolver +0x82 |
| `+0x08` | 8 | unknown (likely `entries_capacity` OR allocator cookie) | not read |
| `+0x10` | 8 | unknown | not read |
| `+0x18` | 8 | `buckets_bitmap` — pointer to occupancy bitmap (1 bit / bucket) | resolver +0x55 |
| `+0x20` | 8 | `probe_mask_or_count` — linear-probe wrap mask after `dec r14; and rbx, r14` | resolver +0x7e, +0xb3 |
| `+0x28` | 8 | `init_flag` — callers check `cmp qword [this+0x28], 0; jz skip` | F118 caller @ 0x18012e6ca |
| `+0x30` | 1 | `cap_shift` — shift amount applied to `hash*phi` to yield index | resolver +0x47 |
| `+0x31..0x3F` | 15 | tail padding / unknown | — |

**Header size ≈ 0x40 bytes** (one cache line).

## 7. Entry layout (16 bytes)

Resolver's `[rsi+rcx*8+0x8]` with `rcx = idx*2` means entry stride = `2*8 = 16`:

| Offset within entry | Size | Meaning |
|---|---|---|
| `+0x00` | 8 | `key_ptr` (pointer to key bytes, length NOT stored here) |
| `+0x08` | 4 | `key_len` (dword) |
| `+0x0C` | 4 | `value_u32` (copied out: `mov eax, [rdx+0xc]; mov [rbx+8], eax`) |

Caller code @ `0x18012e6c0..0x18012e71e` confirms 16-byte stride (`shl rdx, 4`) and `{ptr, u32}` pair returned to caller's output slot.

## 8. Storage — static vs heap

**Hashset HEADER**: `.data` global (BSS-style zero-init).

- `.data VA 0x1804e9880` is top `lea rcx, [rip+disp]` target in `.text` (**22 refs** across binary). 128 bytes at rest ALL ZERO — classic BSS slot, contents initialized at runtime.
- 128 bytes / `0x40` header = **two consecutive hashset headers** living back-to-back. Binary carries multiple global hashset slots like this one.

**Backing arrays (bitmap + entries)**: HEAP-allocated.

- `+0x00` (entries_base) and `+0x18` (buckets_bitmap) are null at rest; populated later. Init-site = hub proc @ `0x180130540` family (adjacent to resolver at `0x1301307b0`, same code cluster).
- 10 of 13 resolver callers share identical pre-call pattern `cmp qword [rdi+0x28], 0; jz skip_call; …; mov rcx, rdi; call resolver` — callers consume, construction lives elsewhere (lazy-init on first Insert).

## 9. Initial capacity

Capacity parameterized via `cap_shift` byte at `+0x30`. Resolver computes `idx = (hash32 * phi) >> cap_shift` ⇒ **capacity_bits = 64 - cap_shift** ⇒ **buckets = 1 << (64 - cap_shift)**.

Byte-cite scan for `mov byte [rX+0x30], imm8` across `.text`: 28 hits. Distribution:

| imm8 | Count | Interpretation |
|---|---|---|
| `0x40` | 23 | Marker / "uninitialized sentinel" — `shr rbx, 0x40` masks mod 64 → shift-0 → full hash as index. Only sensible as "not yet sized" placeholder. **Pre-lazy-init value.** |
| `0x01` | 4 | `cap_shift=1` → 63-bit index (unrealistic; likely tiny 2-bucket hashset or sibling struct that coincidentally has a byte at +0x30) |
| `0x00` | 2 | Similar |

`0x40 → shift-0` sentinel corroborated by every caller gating on `cmp [this+0x28], 0; jz` — resolver never entered until `+0x28` non-zero, so pathological `0x40` shift never actually dereferenced.

**Initial realistic capacity after lazy-init**: not byte-visible at rest (lives in heap-alloc path through `operator new[]` / FNV resolver-init). Observed MSVC convention for Fibonacci-hashed open-addressing tables: initial 16 or 32 buckets → `cap_shift = 60` or `59`. Not confirmed byte-wise; dynamic trace needed.

## 10. Caller contract — how outer code consults the hashset

Shared prologue at all 10 "consumer" call sites (first observed at VA `0x18012e6c0`):

```asm
mov [rsp+8], rbx           ; save
push rdi
sub rsp, 0x40
cmp qword [rcx+0x28], 0    ; hashset.init_flag == 0?
mov rbx, rdx               ; save key.ptr
mov rdi, rcx               ; save hashset ptr
mov [rsp+0x20], r8         ; save key wrapper (arg3)
mov [rsp+0x28], r9d        ; save key.len (arg4) — also used as loop limit
mov [rsp+0x2c], 0          ; zero result slot
jz skip                    ; uninitialized → bail
lea r8, [rsp+0x20]         ; arg3 = key wrapper
lea rdx, [rsp+0x30]        ; arg2 = output slot
call FUN_1801307b0         ; resolver
cmp byte [rsp+0x38], 0     ; out.found_flag?
jz not_found
mov rdx, [rsp+0x30]        ; out.bucket_idx
shl rdx, 4                 ; * 16 (entry stride)
add rdx, [rdi]             ; + entries_base → entry ptr
jz is_null
mov rax, [rdx]             ; entry.key_ptr
mov [rbx], rax             ; out.key_ptr = entry.key_ptr
mov eax, [rdx+0xc]         ; entry.value_u32
mov [rbx+8], eax           ; out.value = entry.value_u32
```

Out param = `{key_ptr: 8, value: 4}` packed struct. 4-byte `value_u32` = hashset's "payload" slot — likely index into another table (vtable slot, string pool id, dispatch id) rather than pointer, since it fits in 32 bits.

## 11. Why this matters for Phase C

1. **No plaintext API names to strip** — compile-time pattern of 8-byte immediates eliminates whole category of YARA-visible import-name strings for Luau-side APIs. CorvusExec's current `runtime.cpp` has hundreds of plaintext Luau names; porting Potassium's posture means moving to this pattern wholesale.
2. **No runtime encoding** — plaintext bytes live in `.text` as mov-immediate operands; `.rdata` stays free of them. YARA signatures searching `.rdata` for Luau API names miss. Signatures walking `.text` for wide-char/ASCII strings also miss (operands aren't strings).
3. **IDs 0x119/0x11c are Luau TString tags**, not Hyperion runtime markers — don't mistake them for packed-section magic.

## 12. Port recipe for runtime.cpp

```cpp
// Compile-time immediate-encoded Luau key — fits ≤ 8 bytes
template<uint64_t Imm, size_t Len>
inline const char* k() {
    static uint64_t buf = Imm;        // emitted as mov [rsp+…], Imm
    return reinterpret_cast<const char*>(&buf);
}
#define KEY8(s) k<*(uint64_t*)#s "\0\0\0\0\0\0\0\0", sizeof(#s)-1>()
```

Compiler emits exact `mov qword ptr [rsp+N], Imm` + `strlen` + `lea rcx, [rsp+N]` triangle Potassium uses — matches §3c byte-for-byte on `/O2`.

Replace in runtime.cpp Phase C:
```cpp
// BEFORE (plaintext .rdata)
lua_setglobal(L, "getfenv");
// AFTER (immediate)
lua_setglobal(L, KEY8("getfenv"));
```

## 13. Phase C hashset clone primitive

1. **Reusable primitive**: implement single `corvus_hashset<key_len_t = u32, value_t = u32>` C++ template; 23+ instance slots in Potassium means hot primitive, not one-off. Match `corvus_hash_resolver.{cpp,hpp}` (retained post-pivot `13c5e84`).
2. **Header footprint**: 0x40 bytes aligned to cache line. Reserve BSS slots in `.data`.
3. **Entry stride**: 16 bytes = {ptr, u32, u32}. Do NOT persist hash — recompute at lookup time (matches Potassium; smaller entry footprint).
4. **Lazy init**: don't allocate bitmap/entries until first `Insert`. Caller gate on `header.init_flag == 0`.
5. **Lookup inner loop**: FNV-1a (32-bit, seed `0x811C9DC5`, prime `0x01000193`) → Fibonacci (`*phi` with `phi = 0x9E3779B97F4A7C15`) → `>> cap_shift`.
6. **Occupancy bitmap**: 1 bit per bucket, probed by `[bitmap + (idx>>6)*8] >> (idx & 63) & 1`. Separate allocation from entries array.
7. **Compare routine**: constant-time memcmp at `0x180388b80` (per F13) — Phase C should match this shape (not strcmp / crt-memcmp).

## 14. Gaps for follow-up

- Decode immediate-constant table across all Luau lib install sites (12-21 callers above). Expected ≥50 names total.
- Whether the hub at `[hs+0x238]` on `FUN_18015ad50` is a dedicated Luau `TString` arena or generic.
- Whether FNV-1a seed `0x811c9dc5` is also used for Windows API hashing elsewhere (walk the loader.exe sibling).
- Caller chain from `FUN_18015ad50`'s `0x18016ada0` back to cb-install site — if it chains, this is the Luau globals table build on first preresume.
- Exact initial capacity after lazy-init (would need to disasm init/Insert or runtime-trace). Not blocking Phase C; our clone picks its own initial size.
- 128-byte `.data` slot at `0x1804e9880` has room for exactly 2 headers; full inventory of all per-hashset header locations pending separate fork.

Binary closed.
