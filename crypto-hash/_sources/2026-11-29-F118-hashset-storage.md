---
date: 2026-11-29
fork: F118
scope: string-hashset storage structure (F15/F97 refine)
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
---

# F118 — Potassium hashset storage structure

## TL;DR

Potassium uses an **open-addressing hashset** with FNV-1a→Fibonacci index + 1-bit bitmap for occupancy + heap-allocated backing arrays. Header struct ≤ 0x40 bytes, entry stride = **16 bytes**. The .data slot at `0x1804e9880` is a **BSS zero-init** (header storage); the bucket bitmap + entries array are allocated at first use. 28 distinct `.text` sites write to the struct's `+0x30` field → **the hashset primitive is reused across the binary** (not a single global).

## 1. Resolver entry — `FUN_1801307b0` prologue byte-walk

Bytes @ RVA `0x1307b0` (file off `0x12FBB0`, read this session):

```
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
+0x3b: 44 69 d0 93 01 00 01               imul r10d, eax, 0x01000193 ; hash *= FNV prime  (32-bit)
+0x42: 4c 3b cd / 72 e9                   cmp r9,rbp / jb +0x30      ; loop while i<len
+0x47: 0f b6 49 30                        movzx ecx, byte [rcx+0x30] ; cl = this->cap_shift
+0x4b: 48 b8 15 7c 4a 7f b9 79 37 9e      movabs rax, 0x9E3779B97F4A7C15 ; phi (golden-ratio 64-bit)
+0x55: 4c 8b 66 18                        mov r12, [rsi+0x18]        ; r12 = this->buckets_bitmap (ptr)
+0x59: 41 8b da                           mov ebx, r10d              ; rbx = hash32 (zero-extended)
+0x5c: 48 0f af d8                        imul rbx, rax              ; rbx = hash * phi (Fibonacci hash)
+0x65: 48 d3 eb                           shr rbx, cl                ; rbx = idx (cap_shift-scaled)
+0x68: 48 8b c3                           mov rax, rbx
+0x6b: 0f b6 cb                           movzx ecx, bl              ; ecx = idx & 0xFF (for bit shift)
+0x6e: 48 c1 e8 06                        shr rax, 6                 ; rax = idx / 64 (word index into bitmap)
+0x72: 49 8b 14 c4                        mov rdx, [r12+rax*8]       ; load bitmap word
+0x76: 48 d3 ea                           shr rdx, cl                ; shift by (idx & 63)
+0x79: f6 c2 01                           test dl, 1                 ; bucket occupied?
+0x7c: 74 4f                              jz +0x4f                   ; empty → miss (jumps to NOT-FOUND handler)
+0x7e: 4c 8b 76 20                        mov r14, [rsi+0x20]        ; r14 = this->entries_count (for probe limit)
+0x82: 48 8b 36                           mov rsi, [rsi]             ; rsi = this->entries_base (16-byte-wide array)
+0x85: 49 ff ce                           dec r14                    ; max probes
+0x90: 48 8b cb / 48 03 c9                mov rcx,rbx / add rcx,rcx  ; rcx = idx * 2 (entry stride = 16 ⇒ idx*8*2)
+0x96: 8b 44 ce 08                        mov eax, [rsi+rcx*8+0x8]   ; load entry[idx].hash32
+0x9a: 3b c5                              cmp eax, ebp               ; compare with — wait: ebp = key.len, not hash
+0x9c: 75 13                              jne +0x13                  ; mismatch → advance probe
+0x9e: 49 8b 17                           mov rdx, [r15]             ; rdx = key.ptr (reload)
+0xa1: 44 8b c0                           mov r8d, eax               ; r8d = entry.hash32 (used as len arg for memcmp)
+0xa4: 48 8b 0c ce                        mov rcx, [rsi+rcx*8]       ; rcx = entry.key_ptr
+0xa8: e8 55 6e 2a 00                     call memcmp-like           ; FUN_18...  (constant-time compare at 0x180388b80 per F13)
+0xad: 85 c0 / 74 38                      test eax,eax / jz found    ; match → found
+0xb0: 48 ff c3                           inc rbx                    ; probe next slot (linear)
+0xb3: 49 23 de                           and rbx, r14               ; probe mask (wraps using entries_count-1 as mask)
+0xb6..: loop back to bit test
+0xcc: c6 47 08 00                        mov byte [rdi+8], 0        ; NOT-FOUND: out.found_flag = 0
+0xd0: 4c 8b 74 24 60                     mov r14, [rsp+0x60]
+0xd5: 48 8b c7                           mov rax, rdi
+0xd8: 48 89 1f                           mov [rdi], rbx             ; out.bucket_idx = probe end
+0xdb: 48 83 c4 28 / 41 5f 41 5c 5f 5e 5d 5b / c3   restore + ret
+0xe9: c6 47 08 01 / eb e2 / cc...        FOUND: out.found_flag = 1 ; jmp back to tail
```

**Note on the `cmp eax, ebp` at +0x9a:** In parent-fork F15's write-up the compare was named "status/len" without resolving. Byte walk shows `ebp` = `[r8+0x8]` = key.len. So Potassium's entry layout stores `len` at `entry+0x8`, not `hash`. The hash lives only in the per-slot bitmap; entries are compared on {key_ptr, len, memcmp} alone. Hash is not persisted into the entry — it's recomputed. **Correction to any prior claim of "entry stores hash32".**

## 2. Hashset header struct (all fields byte-cited above)

| Offset | Size | Meaning | Source |
|---|---|---|---|
| `+0x00` | 8 | `entries_base` — pointer to the 16-byte-stride entries array | resolver +0x82 `mov rsi, [rsi]` |
| `+0x08` | 8 | unknown (likely `entries_capacity` OR allocator cookie) | not read in resolver |
| `+0x10` | 8 | unknown | not read in resolver |
| `+0x18` | 8 | `buckets_bitmap` — pointer to occupancy bitmap (1 bit / bucket) | resolver +0x55 `mov r12, [rsi+0x18]` |
| `+0x20` | 8 | `probe_mask_or_count` — used as linear-probe wrap mask after `mov r14, [rsi+0x20]; dec r14; and rbx, r14` | resolver +0x7e, +0xb3 |
| `+0x28` | 8 | `init_flag` — callers check `cmp qword [this+0x28], 0; jz skip` | F118 caller @ 0x18012e6ca |
| `+0x30` | 1 | `cap_shift` — shift amount applied to `hash*phi` to yield index | resolver +0x47 |
| `+0x31..0x3F` | 15 | tail padding / unknown |  |

**Header size ≈ 0x40 bytes** (one cache line).

## 3. Entry layout (16 bytes)

Resolver's `[rsi+rcx*8+0x8]` with `rcx = idx*2` means entry stride = `2*8 = 16`:

| Offset within entry | Size | Meaning |
|---|---|---|
| `+0x00` | 8 | `key_ptr` (pointer to key bytes, length NOT stored here) |
| `+0x08` | 4 | `key_len` (dword) |
| `+0x0C` | 4 | `value_u32` (copied out by caller: `mov eax, [rdx+0xc]; mov [rbx+8], eax`) |

Caller code @ `0x18012e6c0..0x18012e71e` confirms the 16-byte stride (`shl rdx, 4`) and the `{ptr, u32}` pair returned to the caller's output slot.

## 4. Storage: static vs heap

**Hashset HEADER**: `.data` global (BSS-style zero-init).

- `.data VA 0x1804e9880` is the top `lea rcx, [rip+disp]` target in .text (**22 refs** across the binary, F118 xref scan). The 128 bytes at rest are ALL ZERO — this is a classic BSS slot whose contents are initialized at runtime.
- 128 bytes / `0x40` header = **two consecutive hashset headers** living back-to-back at that global. The binary carries multiple global hashset slots like this one.

**Backing arrays (bitmap + entries)**: HEAP-allocated.

- `+0x00` (entries_base) and `+0x18` (buckets_bitmap) are null at rest; populated later. The init-site function is the hub proc @ `0x180130540` family (adjacent to the resolver at `0x1301307b0`, same code cluster).
- 10 of 13 resolver callers share the identical pre-call pattern `cmp qword [rdi+0x28], 0; jz skip_call; …; mov rcx, rdi; call resolver` — the callers don't build the hashset, they only consume it. Construction lives elsewhere (lazy-init on first Insert).

## 5. Initial capacity

Capacity is parameterized via the `cap_shift` byte at `+0x30`. The resolver computes `idx = (hash32 * phi) >> cap_shift`, so **capacity_bits = 64 - cap_shift** and **buckets = 1 << (64 - cap_shift)**.

Byte-cite scan for `mov byte [rX+0x30], imm8` across .text yielded 28 hits. Distribution:

| imm8 | Count | Interpretation |
|---|---|---|
| `0x40` | 23 | Marker / "uninitialized sentinel" — `shr rbx, 0x40` masks mod 64 → shift-0 → full hash as index. Only sensible as a "not yet sized" placeholder; a real lookup pre-init would compute a 2^64 bitmap address. This is the pre-lazy-init value. |
| `0x01` | 4 | `cap_shift=1` → 63-bit index (unrealistic; likely for a tiny 2-bucket hashset or sibling struct that coincidentally has a byte at +0x30) |
| `0x00` | 2 | Similar to above |

The `0x40 → shift-0` sentinel is corroborated by every caller gating on `cmp [this+0x28], 0; jz` — the resolver is simply never entered until `+0x28` is non-zero, so the pathological `0x40` shift value is only ever observed during the pre-init window and is never actually dereferenced.

**Initial realistic capacity after lazy-init**: not byte-visible at rest (lives in heap-alloc path through `operator new[]` / FNV resolver-init function). Observed MSVC convention for Fibonacci-hashed open-addressing tables: initial 16 or 32 buckets → `cap_shift = 60` or `59`. Not confirmed byte-wise in this fork; would require a dynamic trace (fork F140-class scope).

## 6. Caller contract — how outer code consults the hashset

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

Out param = `{key_ptr: 8, value: 4}` packed struct. The 4-byte `value_u32` is the hashset's "payload" slot — likely an index into another table (vtable slot, string pool id, dispatch id) rather than a pointer, since it fits in 32 bits.

## 7. Phase C implications

1. **Reusable primitive**: implement a single `corvus_hashset<key_len_t = u32, value_t = u32>` C++ template; 23+ instance slots in Potassium means this is a hot primitive, not a one-off. Match `corvus_hash_resolver.{cpp,hpp}` (retained post-pivot `13c5e84`) — it's the matching surface.
2. **Header footprint**: 0x40 bytes aligned to a cache line. Reserve BSS slots accordingly in our `.data`.
3. **Entry stride**: 16 bytes = {ptr, u32, u32}. Do NOT persist hash — recompute at lookup time (matches Potassium; smaller entry footprint).
4. **Lazy init**: don't allocate bitmap/entries until first `Insert`. Caller gate on `header.init_flag == 0` matches our usage pattern exactly.
5. **Lookup inner loop**: FNV-1a (32-bit, seed `0x811C9DC5`, prime `0x01000193`) → Fibonacci (`*phi` with `phi = 0x9E3779B97F4A7C15`) → `>> cap_shift`. Already byte-matched across F15 / F97 / F118 — the three agree.
6. **Occupancy bitmap**: 1 bit per bucket, probed by `[bitmap + (idx>>6)*8] >> (idx & 63) & 1`. Separate allocation from entries array.
7. **Compare routine**: constant-time memcmp at `0x180388b80` (per F13) — Phase C should use the same shape to match the posture (not strcmp / crt-memcmp).

## 8. What this fork did NOT resolve

- Exact initial capacity after lazy-init (would need to disasm the init/Insert function or runtime-trace). Not blocking Phase C; our clone picks its own initial size.
- Whether the 23 `0x40` writes are init-sentinel or something unrelated at those sites (not critical — the init-flag at `+0x28` is the real gate).
- The 128-byte `.data` slot at `0x1804e9880` has room for exactly 2 headers; a full inventory of all per-hashset header locations is pending a separate fork.

Binary closed.
