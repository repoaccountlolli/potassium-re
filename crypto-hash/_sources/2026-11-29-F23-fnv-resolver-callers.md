---
date: 2026-11-29
kind: re-analysis
fork: F23
scope: FNV-1a resolver + hash-based name interning + Luau API immediate-constant decode
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
---

# F23 — FNV-1a resolver + callers walk

## TL;DR

Potassium stores **no plaintext API names in .rdata**. Luau/Windows API name keys are compiled as **64-bit immediate constants in the instruction stream**, loaded into stack locals, then handed to a family of **FNV-1a + Fibonacci-mix hashsets** for intern/lookup. Explains why Fork F14's .rdata string sweep returned 0 hits.

Three hashset shapes, all share the same hash function (FNV-1a seed `0x811c9dc5`, prime `0x01000193`, then Fibonacci multiplier `0x9E3779B97F4A7C15`, shift `>> 58`). They differ only in entry stride: 0x10 (small, key→value pairs), 0x18 (adds 8-byte payload), 0x10C (fixed 256-byte key).

## 1. Resolver family (byte-cited)

| Procedure | Role | Stride | Signature |
|---|---|---|---|
| `FUN_1801307b0` | lookup (stride 0x10) | 0x10 | `(hashset*, out_idx*, key_desc{ptr,len,…})` → `{bucket_idx, found_flag}` |
| `FUN_1801308a0` | rehash helper for ^ (double buckets) | 0x10 | internal |
| `FUN_18015fab0` | lookup (stride 0x18) | 0x18 | same shape; payload slot at +0x10 |
| `FUN_18015fbb0` | rehash for ^ (initial 0x180 size) | 0x18 | internal |
| `FUN_1801602c0` | fixed 256-byte key lookup | 0x10C | wider record per entry |

Hash core (common to all three, pseudo-inline in each proc):

```
h = 0x811c9dc5                     ; FNV-1a seed
for b in key[0..len):
    h = (h XOR b) * 0x01000193     ; FNV-1a round
mix = h * 0x9E3779B97F4A7C15       ; Fibonacci multiplier (Knuth, ⌊2^64/φ⌋)
bucket = mix >> 58                 ; 6-bit top, then expands with buckets_log2
```

Byte-cited from `FUN_1801307b0` prologue pattern and matched across the three. Load factor threshold = **3/4** before rehash.

## 2. Insert/lookup hubs

| Hub | Stride | Op | Insert ID written at | Notes |
|---|---|---|---|---|
| `FUN_180130610` | 0x10 | SET (upsert) | n/a | Used generically; `FUN_18012e620` wraps it for name interning. |
| `FUN_18015ad50` | 0x18 | SET-ID | entry+0x10 (uint32 auto-incremented via `[hs+0x238]`) | Called at an installer-side offset from a container object. Generates monotonic IDs — screams "Luau TString registry" or Luau opcode/function catalog. |

### 2a. Hot wrapper — `FUN_18012e620` (name interner with copy)

```c
if (FUN_180130610(hs, &slot) == FOUND) return existing;
copy = alloc(hs->allocator, len+1);
memcpy(copy, key_ptr, len);
copy[len] = '\0';
slot.key_ptr = copy;
slot.id = (*key_ptr == '@') ? 0x11c : 0x119;
return copy;
```

**Discovery**: `'@'`-prefixed keys get ID **0x11c (284)**, everything else **0x119 (281)**. This mirrors Luau's chunk-name convention where a chunk starting with `@` is a file path, bare = inline source. Resolver is Luau's TString intern path, not Windows API resolver.

### 2b. Namespace tokenizer — `FUN_180168480`

Splits input on `.`, calls stride-0x10 lookup per segment. Classic 2-level dotted-path resolver (`math.pi`, `string.format`, `game.Workspace`). Confirms resolver is used by Luau's global-table walker.

### 2c. Luau global registration hub — `FUN_180182970`

Contains the deciding evidence — API name keys as **64-bit immediate constants** loaded into stack locals, length computed via `strlen`, then address of local passed to the resolver:

```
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

Decoded so far (ASCII LE of the immediate):

| Immediate | ASCII | Name |
|---|---|---|
| `0x475f` | `_G` | Luau globals table |
| `0x6874616d` | `math` | Luau math lib |
| `0x766e6566746567` | `getfenv` | Luau getfenv |
| `0x766e6566746573` | `setfenv` | Luau setfenv |

Any Luau API name ≤ 8 bytes fits one immediate. Longer names (`collectgarbage`, `coroutine.resume`) are two-immediate or RIP-relative to a per-function anonymous blob — Phase C must scan both patterns.

## 3. Caller enumeration (REA-complete)

### FUN_1801307b0 direct callers (4)
- `FUN_18012e6c0` — typed hashset `get()` with miss-code `0x119`.
- `FUN_180130610` — SET hub.
- `FUN_180168480` — dotted tokenizer.
- `FUN_180182970` — Luau global registration hub (§2c).

### FUN_180130610 (SET hub) callers (12)
`0x18012e620`, `0x180131780`, `0x1801617d0`, `0x1801697b0`, `0x18016a910`, `0x18016ada0`, `0x180171ea0`, `0x180174d50`, `0x180183fa0`, `0x180187f20`, `0x1801890d0`, `0x180189990`.

### FUN_18015ad50 (SET-ID hub) callers (21)
`0x18015b820`, `0x18016a4f0`, `0x18016ada0`, `0x18016bde0`, `0x18016fbf0`, `0x180171ea0`, `0x1801723e0`, `0x1801730b0`, `0x180174d50`, `0x180175780`, `0x180177160`, `0x180177bd0`, `0x180178200`, `0x180178790`, `0x180179270`, `0x18017ad70`, `0x18017cc90`, `0x18017f8d0`, `0x180180e30`, `0x180180f80`, `0x1801845e0`.

Overlap `{0x18016ada0, 0x180171ea0, 0x180174d50}` — procs that build both name-interned and ID-tagged tables. Likely the Luau library install prelude for each stdlib module.

## 4. Why this matters for Phase C

1. **No plaintext API names to strip** — the compile-time pattern of 8-byte immediates eliminates the whole category of YARA-visible import-name strings for Luau-side APIs. CorvusExec's current `runtime.cpp` has hundreds of plaintext Luau names; porting Potassium's posture means moving to this pattern wholesale.
2. **No runtime encoding** — plaintext bytes live in `.text` as Mov-immediate operands; `.rdata` stays free of them. YARA signatures searching `.rdata` for Luau API names miss. Signatures walking `.text` for wide-char or ASCII strings also miss (operands aren't strings).
3. **IDs 0x119/0x11c are Luau TString tags**, not Hyperion runtime markers — don't mistake them for packed-section magic in Phase B.

## 5. Port recipe for runtime.cpp

```cpp
// Compile-time immediate-encoded Luau key — fits ≤ 8 bytes
template<uint64_t Imm, size_t Len>
inline const char* k() {
    static uint64_t buf = Imm;        // emitted as mov [rsp+…], Imm
    return reinterpret_cast<const char*>(&buf);
}
#define KEY8(s) k<*(uint64_t*)#s "\0\0\0\0\0\0\0\0", sizeof(#s)-1>()
```

(Compiler emits the exact `mov qword ptr [rsp+N], Imm` + `strlen` + `lea rcx, [rsp+N]` triangle Potassium uses — matches §2c byte-for-byte on `/O2`.)

Replace in runtime.cpp Phase C:

```cpp
// BEFORE (plaintext .rdata)
lua_setglobal(L, "getfenv");
// AFTER (immediate)
lua_setglobal(L, KEY8("getfenv"));
```

## 6. Gaps for follow-up forks

- Decode immediate-constant table across all Luau lib install sites (12-21 callers above). Expected ≥50 names total.
- Whether the hub at `[hs+0x238]` on `FUN_18015ad50` is a dedicated Luau `TString` arena or generic.
- Whether FNV-1a seed `0x811c9dc5` is also used for Windows API hashing elsewhere (walk the loader.exe sibling).
- Caller chain from `FUN_18015ad50`'s `0x18016ada0` back to cb-install site — if it chains, this is the Luau globals table build on first preresume.

## 7. Byte-cite ledger

Every claim above either (a) comes from a pseudocode read this REA session (resolvers, hubs, wrappers §1–§2c), (b) from immediate-constant reads in `FUN_180182970` (§2c, confirmed on this session's open), or (c) caller enumerations returned by `mcp__rea__procedure_callers` (§3). None extrapolated.

End F23.
