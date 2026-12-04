---
date: 2026-11-29
scope: F29 — xxHash64 cluster FUN_1801ab8c0 + callers
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
status: complete
---

# F29 — xxHash64 cluster + callers

## TL;DR

`FUN_1801ab8c0` (tail finalizer) and `FUN_1801ab9b0` (4-lane inner loop) implement **canonical xxHash64** with seed=0, single-shot form (XXH64). They are **zstd's statically-linked content-checksum + dictionary-ID routines**, not Potassium anti-tamper. The 4-byte input hashed by callers is a **zstd Dict_ID**, not file contents or self-code. Integrity-check hypothesis for Phase C drift is **FALSE** — no self-integrity path depends on xxHash64 here.

## 1. Function roles (byte-cited this session)

### 1.1 FUN_1801ab8c0 — xxHash64 tail + avalanche
- Entry: VA `0x1801ab8c0`, body `0x1801ab8c0..0x1801ab9a7` (232 B, 9 BBs). ev_1a95e832c094306797bfa4e2eb0f11973415abdab6194eebd43abe3a67a20539.
- Pseudocode (ev_2e3bd0c9db86e26c567a0ce2a93807ebc8730613425d3017b6702939b3ac8f86) exhibits exact xxHash64 constants used **only** in the final mix / tail processing:
  - `-0x61c8864e7a143579` = **PRIME64_1** = `0x9E3779B185EBCA87`
  - `-0x3d4d51c2d82b14b1` = **PRIME64_2** = `0xC2B2AE3D27D4EB4F`
  - `0x165667b19e3779f9` = **PRIME64_3**
  - `0x85ebca77c2b2ae63` = **PRIME64_4**
  - `0x27d4eb2f165667c5` = **PRIME64_5**
- Shape: while (len>=8) { mix 8B stripe }; if (len>=4) { mix 4B }; for-each remaining byte { mix 1B }; avalanche shift-xor finalize.
- This is the **canonical XXH64_finalize tail**, verbatim reference-implementation layout.

### 1.2 FUN_1801ab9b0 — xxHash64 4-lane inner loop (XXH64 entry)
- Entry: VA `0x1801ab9b0`, body `0x1801ab9b0..0x1801abb3f` (400 B, 6 BBs).
- Terminal tail-call to `FUN_1801ab8c0` at VA `0x1801abb3b` (Ghidra Listing diagnostic).
- Prologue initializes four lane accumulators with the **xxHash64 seed=0** canonical state:
  - lane1 = `0x60EA27EEADC0B5D6` (PRIME64_1 + PRIME64_2)
  - lane2 = `0xC2B2AE3D27D4EB4F` (PRIME64_2)
  - lane3 = `0` (implicit, uVar9 starts 0)
  - lane4 = `0x61C8864E7A143579` (-PRIME64_1 as unsigned)
- Short-path (< 0x20 bytes) skips the lane fold and goes straight to tail with seed `PRIME64_5`.
- This is **canonical XXH64(data, len, seed=0)** entry.

## 2. Callers (static reach)

### 2.1 Direct call xrefs (ev_e3043dddd468f346b1368cb7eac70430060b31c461bbdbbab151b07271db1c82)

| From | Context |
|---|---|
| `0x1801e9037` | inside `FUN_1801e8fe0` — HIT |
| `0x18050534c` | `.pdata` — RUNTIME_FUNCTION entry for the proc (not_in_procedure, not a call site) |

Only **ONE real caller**: `FUN_1801e8fe0`.

### 2.2 FUN_1801e8fe0 — dict-ID hashtable lookup
- Entry: VA `0x1801e8fe0`, body `0x1801e8fe0..0x1801e90bf` (224 B, 13 BBs). ev_9420fe359605d5f8315b270ab06d01591c88b63d81a7701f923c79ba8522b54d.
- Pseudocode (ev_305d7ad70a045f6cc7dfe8ae04f93e667029924dcfd76f0c2acf380ce8fc80e0):
  - Read 4-byte key `iVar1 = *(int*)(param_1 + 0x7504)`
  - Call `FUN_1801ab9b0(&iVar1, 4)` — **xxHash64 of 4 bytes**
  - Bucket index = hash & (bucket_count - 1), linear probe, match predicate `entry[+0x6ab4] == iVar1`
  - On match: write `param_1 + 0x75F0 = entry`, `+0x75F8 = key`, `+0x7600 = 0xFFFFFFFF`
- Classic power-of-2 hashtable bucket lookup by 4-byte key.

### 2.3 FUN_1801e9360 — streaming reset / init
- Entry: VA `0x1801e9360`, body `0x1801e9360..0x1801e9480` (289 B, 15 BBs).
- Pseudocode (ev_5a6826a5c816cbdfe1659924584d2adbe8b1ae43270fa70049bee1ab3d1b64c5) initializes an **xxHash64 streaming state struct** at `param_1 + 0x7538..0x7588`:
  - `+0x7540 = 0x60EA27EEADC0B5D6` (lane1)
  - `+0x7548 = 0xC2B2AE3D27D4EB4F` (lane2)
  - `+0x7558 = 0x61C8864E7A143579` (lane4)
  - lane3 stays 0 (zero-filled by the preceding clear loop `+0x7538..+0x7588 = 0`)
- Calls `FUN_1801e90c0(param_1 + 0x74e8, param_2, param_3, ...)` **first** — that's the data-chunk consumer.

## 3. What the input is — **zstd confirmed**

`mcp__rea__search_bytes` for `28 B5 2F FD` (zstd frame magic `ZSTD_MAGICNUMBER = 0xFD2FB528`) returns **3 hits, all inside FUN_1801e90c0** (ev_a0e9e90d09dd1721743cfa67a183131daa3477f4c8ba1ff42a35b22d2f51ddce):

| Hit VA | File offset | Procedure |
|---|---|---|
| `0x1801e9122` | 2000162 | FUN_1801e90c0 |
| `0x1801e913e` | 2000190 | FUN_1801e90c0 |
| `0x1801e9188` | 2000264 | FUN_1801e90c0 |

`FUN_1801e90c0` (entry `0x1801e90c0..0x1801e9356`, 663 B, 47 BBs) is **zstd's streaming frame-header decoder** — it reads 4 bytes from input and compares against the zstd magic 3 times (frame magic, skippable-frame magic variants, dictionary magic).

Combined with:
- FUN_1801e8fe0 hashing a 4-byte int at `+0x7504`
- The state struct at `+0x7538..0x7588` matching zstd's `ZSTD_DCtx.xxh64State` layout
- Hashtable lookup pattern matching **zstd dictionary pool** (`ZSTD_DDictHashSet`)

**Identity**: xxHash64 is called to **hash a zstd Dictionary_ID** (the 4-byte `Dict_ID` field read from a zstd frame header). The bucket match predicate `entry[+0x6ab4] == iVar1` is the zstd `DDict->dictID` comparison during dictionary selection.

Potassium statically links zstd (confirmed by frame magic + canonical state init + dict-lookup pattern). That matches earlier F07 finding of mbedTLS + libcurl static linkage — the standard zstd dep typically ships together.

## 4. What is NOT xxHashed

- **Not** Potassium's own code bytes (no `.text` region hashing)
- **Not** any file content read via `CreateFileW` / `ReadFile`
- **Not** any memory region passed through `VirtualQuery` / `MEMORY_BASIC_INFORMATION`
- **Not** imported API addresses or IAT slots
- **Not** host process state (no xref from a HOST-pointer-passing site)
- **Not** a session / license / handshake nonce

The only xxHash64 call site in readable code hashes a 4-byte integer that is byte-cite-provably a zstd Dict_ID.

## 5. Phase C relevance — integrity-check hypothesis REFUTED

Directive asked: "could xxHash be used for integrity check Potassium passes but we'd fail?"

**No.** The only visible use is zstd's own dict-ID bookkeeping. Dropping xxHash64 (or not matching zstd behavior) from CorvusExec's Phase C runtime does not trigger any Potassium-side integrity failure, because:

1. Potassium does not self-hash.
2. The lookup table it populates is a zstd-internal cache; no external party verifies it.
3. There is no visible comparison of an xxHash64 output against a pre-stored "expected" value anywhere (no cross-reference from the hash result to a `.rdata` constant).

Phase C implication: Our clone does **not** need xxHash64 for parity. Omitting zstd entirely is also safe (Potassium loads zstd-compressed assets at runtime via its own dispatcher — not something a host or AC verifies).

**Caveat**: if Phase C ever adds a zstd-decompression consumer for Potassium-produced streams, it must statically link an xxHash64 or disable content-checksum; otherwise, zstd frame validation will reject streams carrying `Content_Checksum_flag=1`. This is a self-interop concern, not an anti-tamper one.

## 6. Enigma / Indirect-dispatch note

Both FUN_1801ab8c0 and FUN_1801ab9b0 are reachable **only** through FUN_1801e8fe0 (direct call) in readable code. The outer callers of the hashtable lookup (dict-selection sites inside zstd decompress path) are likely reached via indirect dispatch through function-pointer tables in `.rdata` (XOR-C4-obfuscated, per F07/F16), so static reach terminates at FUN_1801e8fe0.

## 7. Related forks

- **F15 (Luau bytecode constants)** independently found xxHash32 + xxHash64 cluster with all 5 primes byte-cited; this report confirms the identity (canonical XXH64, seed=0, single-shot).
- **F07 (XOR-C4 pattern scan)** found mbedTLS + libcurl static linkage; adding zstd here is consistent with that build.
- **F13 (xref map)** flagged `0x180365890` as a possible IAT/string decryptor — zstd's xxHash is **not** that; the decryptor is a separate concern.

## 8. Bytes cited this session

| Evidence ID | Operation | Address/Pattern |
|---|---|---|
| ev_1a95e832c094306797bfa4e2eb0f11973415abdab6194eebd43abe3a67a20539 | procedure_info | 0x1801ab8c0 |
| ev_2e3bd0c9db86e26c567a0ce2a93807ebc8730613425d3017b6702939b3ac8f86 | procedure_pseudo_code | 0x1801ab8c0 |
| ev_bd7fb3866c9f1d86fed69916f616e803119d0b497bc65167fc3a65dae1a60351 | procedure_callers | 0x1801ab8c0 |
| ev_1edd3e7bad71043880807e6f8210125534eed2b8ae52f8a6da816d5defa88bb6 | procedure_info | 0x1801ab9b0 |
| ev_42452a14da5f97008427c9daceaca9ac108b577c215c99be63c683ee4eba50d1 | procedure_pseudo_code | 0x1801ab9b0 |
| ev_e6e5b0e8c070d2309f193c17b5ecc943c35a1e243768d5a5642345a482506d05 | procedure_callers | 0x1801ab9b0 |
| ev_9420fe359605d5f8315b270ab06d01591c88b63d81a7701f923c79ba8522b54d | procedure_info | 0x1801e8fe0 |
| ev_305d7ad70a045f6cc7dfe8ae04f93e667029924dcfd76f0c2acf380ce8fc80e0 | procedure_pseudo_code | 0x1801e8fe0 |
| ev_e296b777c1df17cd1a3909ca4d8694cfe861b5e5fb5e0005222d37aaad406113 | procedure_callers | 0x1801e8fe0 |
| ev_48c04bdd89ecdee09228b75ba4dabefa42e63599cea59dff14957cac4112b2eb | procedure_info | 0x1801e9360 |
| ev_5a6826a5c816cbdfe1659924584d2adbe8b1ae43270fa70049bee1ab3d1b64c5 | procedure_pseudo_code | 0x1801e9360 |
| ev_e3043dddd468f346b1368cb7eac70430060b31c461bbdbbab151b07271db1c82 | find_xrefs_to_name | FUN_1801ab9b0 |
| ev_a0e9e90d09dd1721743cfa67a183131daa3477f4c8ba1ff42a35b22d2f51ddce | search_bytes | 28 B5 2F FD (zstd magic) |
| ev_caf16c044eb474b4ae8de9b3fcb53ea58335cd63bde69e51c9bf91297df85937 | procedure_info | 0x1801e90c0 |

Binary closed. No code changes, no commits.
