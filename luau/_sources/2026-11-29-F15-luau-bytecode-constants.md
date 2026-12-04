---
date: 2026-11-29
fork: F15
scope: Luau bytecode constants + VM fingerprints
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
provider: Ghidra 12.1.4
---

# F15 — Luau bytecode constants + VM fingerprint search

**Task:** determine if Potassium embeds its own Luau VM or rides the host's.

## 1. Headline

**Potassium does NOT embed a Luau VM.** It rides the host (RobloxPlayerBeta.dll) Luau VM through callback-slot hijack at `gS + 0x6F8` (preresume), `gS + 0x6B8` (userthread), with `gS + 0x6A8` (interrupt) NULL'd. The DLL's own hashes (FNV-1a 32/64, xxHash32/64) exist for API-name resolution and internal tables, not for Luau string hashing.

Confirmed by: 0 Luau bytecode magic bytes, 0 defined Luau strings, no 256-entry opcode dispatch table, preresume handler drives on abstract state codes (0-11) in `gS+0x738` rather than Luau opcodes.

## 2. Bytecode magic bytes — ALL ABSENT

Searched all sections (Headers + .text + .rdata + .data + .pdata + .rsrc + .reloc + tdb, 5,375,288 bytes total):

| Signature | Bytes | Matches |
|---|---|---|
| `RBXL` (Roblox Luau serialized) | `52 42 58 4C` | **0** |
| `\x1BLuaQ` (Lua 5.1 compiled) | `1B 4C 75 61 51` | **0** |

No Luau/Lua bytecode blob is embedded in the binary at rest. If a VM were embedded it would carry at least one built-in script (stdlib stubs, print bridge) in bytecode form; none exists.

## 3. Luau strings — ALL ABSENT

Ghidra-defined string inventory searched (case-insensitive literal):

| Query | Matches |
|---|---|
| `luau` | **0** |
| `Luau` | **0** |
| `lua_` | **0** |
| `LUA_T` | **0** |
| `LOP_` | **0** |
| `RBXL` | **0** |
| `print` | **0** |
| `pcall` | **0** |

Scope caveat (from REA tool): "Only Ghidra-defined string Data is observed; packed or undefined string bytes may be absent." Confirmed per **§5** below that this is caused by project-wide XOR-0xC4 obfuscation — every Ghidra-readable string is `??^0xC4` at rest. None of the above substrings appear in XOR-C4'd form either (see §5.3).

## 4. Hash algorithm fingerprints — ALL FOUR PRESENT

Byte-cited hits of hash magic primes:

### 4.1 FNV-1a 32-bit
- Offset basis `0x811C9DC5` (bytes `C5 9D 1C 81`): **5 hits** at `0x1801307cc`, `0x1801309e0`, `0x18015facc`, `0x18015fcf6`, `0x1801602de`.
- Prime `0x01000193` (bytes `93 01 00 01`): **≥20 hits** (search paged, cursor non-null), distributed across the same functions + 0x180235000s + 0x1802d3000s cluster.

**Verified canonical FNV-1a loop** — pseudo-decompile of `FUN_1801307b0` (which holds `0x1801307cc` prime hit):
```
uVar8 = 0x811c9dc5;
if (uVar2 != 0) {
  uVar7 = 0;
  do {
    pbVar1 = (byte *)(uVar7 + *param_3);
    uVar7 = uVar7 + 1;
    uVar8 = (*pbVar1 ^ uVar8) * 0x1000193;
  } while (uVar7 < uVar2);
}
```
This is textbook FNV-1a 32-bit over `(bytes, length)` input. It then masks `uVar8 * -0x61c8864680b583eb >> shift` to select a bucket — bitmap-indexed open-addressing hash table lookup. Potassium uses FNV-1a 32-bit as a **hashtable key function**, not as a Luau string hasher (Luau's own string hash is a different algorithm with seed 1).

### 4.2 FNV-1a 64-bit
- Offset basis `0xCBF29CE484222325` (bytes `25 23 22 84 E4 9C F2 CB`): **≥20 hits** at `0x180100a94`, `0x180101bda`, `0x180104deb`, and across a dense cluster in `0x180100000-0x180114000`.

Cluster size and density indicate a second hash family used for different tables (probably longer keys where 64-bit matters — API-name resolution is a canonical use).

### 4.3 xxHash32
All five standard xxHash32 primes present in a tight cluster:

| Prime | Value | Bytes (LE) | Representative hit |
|---|---|---|---|
| PRIME32_1 | 0x9E3779B1 | `B1 79 37 9E` | `0x1801a8f55` |
| PRIME32_2 | 0x85EBCA77 | `77 CA EB 85` | `0x1801abd8c` |
| PRIME32_3 | 0xC2B2AE3D | `3D AE B2 C2` | `0x1801ab8ce` |
| PRIME32_4 | 0x27D4EB2F | `2F EB D4 27` | `0x1801ab952` |
| PRIME32_5 | 0x165667B1 | `B1 67 56 16` | `0x1801ab921` |

Cluster bounded by `FUN_1801a8e40` – `FUN_1801ae580` (procedures at 0x1801a8e40, 0x1801ab8c0, 0x1801ab9b0, 0x1801abb40, 0x1801abd00, 0x1801ac120, 0x1801ae580).

### 4.4 xxHash64
- Combined magic word `0x9E3779B185EBCA87` (bytes `87 CA EB 85 B1 79 37 9E`): **4 hits** at `0x1801ab8d8`, `0x1801aba0b`, `0x1801abb93`, `0x1801abd11`.

**Verified canonical xxHash64 implementation** — pseudo-decompile of `FUN_1801ab8c0`:
```
param_1 ^= rotate_left(lVar2 * PRIME64_2, 31) * PRIME64_1;
param_1 = rotate_left(param_1, 27) * PRIME64_1 + 0x85ebca77c2b2ae63;
// ...
param_1 ^= uVar1 * PRIME64_1;
param_1 = rotate_left(param_1, 23) * PRIME64_2 + 0x165667b19e3779f9;
// ...
param_1 ^= byte * 0x27d4eb2f165667c5;
param_1 = rotate_left(param_1, 11) * PRIME64_1;
uVar3 = (param_1 >> 33 ^ param_1) * PRIME64_2;
uVar3 = (uVar3 >> 29 ^ uVar3) * 0x165667b19e3779f9;
return uVar3 >> 32 ^ uVar3;
```
Where `PRIME64_1 = 0x9E3779B185EBCA87` (`-0x61c8864e7a143579` two's complement) and `PRIME64_2 = 0xC2B2AE3D27D4EB4F` (`-0x3d4d51c2d82b14b1`). All five xxHash64 primes confirmed:
- PRIME64_1 = 0x9E3779B185EBCA87 ✓
- PRIME64_2 = 0xC2B2AE3D27D4EB4F ✓
- PRIME64_3 = 0x165667B19E3779F9 ✓
- PRIME64_4 = 0x85EBCA77C2B2AE63 ✓
- PRIME64_5 = 0x27D4EB2F165667C5 ✓

## 5. global_State struct — gS+ offset evidence

### 5.1 cb-install bytes reconfirmed

| Primitive | Bytes | VA | Matches |
|---|---|---|---|
| `mov [rdi+0x6F8], rax` (cb.preresume) | `48 89 87 F8 06 00 00` | `0x1803423d0` | 1 (inside `FUN_180342380`) |
| `mov [rdi+0x6B8], rax` (cb.userthread) | `48 89 87 B8 06 00 00` | `0x18034c2df`, `0x18034c3c0` | 2 |
| `mov qword [rdi+0x6A8], 0` (cb.interrupt=NULL) | `48 C7 87 A8 06 00 00 00 00 00 00` | `0x18034c2e6` | 1 |

The parent session's posture ground-truth already locked these; F15 re-verifies no additional install sites exist.

### 5.2 Preresume installer body (`FUN_180342380` at `0x180342380`)

Full offset write pattern visible after the cb.preresume store:
```
lVar3 = *(param_1 + 0x18);                  // ctx->off_18 = P (or gS alias)
*(lVar3 + 0x6A0) = 120000;                  // interrupt-cadence value
*(lVar3 + 0x6F8) = FUN_180343ae0;           // cb.preresume   <-- 0x1803423D0
*(lVar3 + 0x700) = FUN_180342b80;           // callback at +0x700
FUN_180361ba0(lVar3 + 0x710, param_1, ...); // struct init at gS+0x710
*(lVar3 + 0x738) = 1;                       // state machine = 1 (INIT)
FUN_1803610b0(param_1, lVar3 + 0x668, 0, 0);// call with gS+0x668
*param_2 = *(int*)(lVar3 + 0x738) == 0;     // return success iff state==0 at end
```

Struct offsets in gS/P this installer uses: **0x18** (parent ctx↔inner), **0x6A0** (dword=120000), **0x6F8** (preresume cb), **0x700** (secondary cb), **0x710** (sub-struct base), **0x738** (state dword), **0x208** (env-var ptr), **0x668** (callee arg), **0x740** (used by FUN_180324980), **0x1240** (secondary context), **0x1410** (status mirror).

### 5.3 Preresume handler body (`FUN_180343ae0` at `0x180343ae0`)

This is the function installed into cb.preresume. It is **a state-machine dispatcher**, NOT a Luau opcode interpreter:
```
switch (*(param_2 + 0x738)) {  // state 0..11 — NOT Luau opcode (which would be 0..83)
case 1: /* INIT:  run FUN_180343010, handle 200-299 range */ break;
case 2: /* EXEC:  FUN_1803437c0(param_1, param_2, status) */ break;
case 3: /* WAIT:  handle 200-299 as OK, else error 9 */ break;
case 4: /* ERROR-CHECK: 0xDC → state=5; else FUN_180342cb0 */ break;
case 5: /* DONE */ break;
case 6: /* YIELD: FUN_180361560(gS+0x710, ..., local_res20) */ break;
case 7: /* THREAD-CHAIN: traverse (gS+400).off_10 linked list */ break;
case 8: /* CALL_C: FUN_180343620 if 200-299 */ break;
case 9: /* STEP_ERROR: write error code into chain */ break;
case 10: /* SPECIAL: 0x162 → FUN_18032fbe0 + FUN_180325680 */ break;
case 11: /* SUCCESS: 0xFA path */ break;
}
```

The dispatch keys (1-11) and status codes (0xDC=220, 0xFA=250, 0x162=354) do NOT match Luau's OP enum or Luau's thread status enum. They are **Potassium's own task-scheduler state codes**. The preresume cb is a **cooperative scheduler tick** that drives the host VM via other APIs each resume, not a bytecode interpreter.

## 6. XOR-0xC4 pointer tables — new finding beyond F15 scope

Reading the install-site data references revealed that XOR-0xC4 obfuscation extends to **pointer and integer constant tables**, not only strings. Byte-cited:

### 6.1 Env-var prefix string at `0x1804071DC` (32 bytes)
Raw: `85 91 90 8C F9 C4 C4 C4 C4 C4 C4 C4 97 90 85 96 90 90 88 97 E4 AA AB B0 E4 A5 B2 A5 AD A8 A5 A6`

XOR each byte with 0xC4 →
- `85 91 90 8C F9 C4` → `"AUTH="` + NULL (5-byte prefix + terminator, matches posture doc §2 "5-byte string lookup in FUN_180342380")
- Then 6×NULL pad
- `97 90 85 96 90 90 88 97 E4 AA AB B0 E4 A5 B2 A5 AD A8 A5 A6` → `"STARTTLS not availab"` (continues past boundary, is start of a diagnostic message string)

So Potassium parses `AUTH=<token>;…` from its environment-variable injection payload.

### 6.2 Status-name LUT at `0x180407790` (16 × 8-byte XOR-C4 pointer entries)
Decoded entry pointers (XOR each byte of the 8-byte slot with 0xC4):

| State | LUT ptr | VA |
|---|---|---|
| 0 | bytes 64 bd 84 44 c5 c4 c4 c4 | **0x180407960** |
| 1 | bytes 6c bd 84 44 c5 c4 c4 c4 | **0x180407968** |
| 2 | bytes 70 bd 84 44 c5 c4 c4 c4 | **0x1804079B4** |
| 3 | bytes 78 bd 84 44 c5 c4 c4 c4 | **0x1804079BC** |
| 4 | bytes 84 ab 84 44 c5 c4 c4 c4 | **0x180406F40** |
| 5 | bytes 0c bd 84 44 c5 c4 c4 c4 | **0x1804079C8** |
| 6 | bytes e8 b2 84 44 c5 c4 c4 c4 | **0x18040762C** |
| 7 | bytes 1c bd 84 44 c5 c4 c4 c4 | **0x1804079D8** |

This is the state→name lookup FUN_180343ae0's `FUN_180319360(..., DAT_180407a18, *(0x180407790 + state*8), ...)` uses to format error messages. Every pointer here is XOR-0xC4 encoded at rest — loaded via obfuscating fetch (there must be an unobfuscator helper between `[DAT_180407790 + idx*8]` load and use).

### 6.3 Pointer+int table at `0x180407750` (128 bytes)
Mixed pointer and small-integer values, every 8-byte slot XOR-0xC4:
- Slot[0]: `0x180407738` (back-ref into same region)
- Slot[1]: `0x180413412`
- Slot[5]: integer **0x1F8** (504)
- Slot[6]: integer **0x14E** (334)
- ... etc.

**Phase-C implication**: the XOR-C4 post-link pass must cover `.rdata` pointer constants too, not just strings. Phase-2 posture plan §2 line `"Plaintext IAT strings 0 (+ entire TLS/LoadCfg/Debug dirs XOR-0xC4 obfuscated on disk)"` understates it — Potassium applies the key to **every static constant in referenced lookup tables** including return-trampoline VAs.

## 7. Luau VM embed test — NEGATIVE

If Potassium embedded a full Luau VM:
1. ❌ **256-entry opcode dispatch table in .rdata** — would be a visible run of 256 consecutive `0x18000____`-based VAs. The state machine in §5.3 has 12 cases, not 256.
2. ❌ **Luau builtin string table** — `"print" "pcall" "string" "math" "table" "ipairs" "pairs"` would be in .rdata, plaintext or XOR-C4. None found (also cross-checked XOR-C4 of `"print"` = `B4 B6 AD B5 B0` and `"pcall"` = `B4 A7 A0 A8 A8`, searched in §3 parent batch).
3. ❌ **Luau bytecode magic** — zero hits on `RBXL` / `\x1BLuaQ`.
4. ❌ **Luau's own hash seed** — Luau uses seeded hash with seed=1 or runtime-randomized; the FNV-1a found here uses the classic `0x811C9DC5` seed, which Luau's `luaS_hash` does not use.

Conclusion (byte-cited): **Potassium hosts no Luau VM.** It depends on the host RobloxPlayerBeta.dll's embedded Luau VM, reaching it through:
- Callback install at `gS+0x6F8` (preresume) — handler runs on host's `preresume` event
- Callback install at `gS+0x6B8` (userthread)
- `gS+0x6A8` (interrupt) kept NULL to not trip host interrupt accounting
- Preresume handler marshals state through its own 12-state scheduler and calls back into host via `FUN_180360c10`, `FUN_180324980`, `FUN_180343620`, etc. — these call sites are what actually push/pop onto the host Luau stack.

## 8. Phase-C implications for CorvusExec clone

| Potassium property | Relevant finding | Phase-C action |
|---|---|---|
| FNV-1a 32-bit API hasher | FUN_1801307b0 uses seed 0x811C9DC5 prime 0x1000193 for API-name lookup | Mirror seed/prime; Potassium's lazy IAT resolver can be clone-written with the same constants |
| xxHash64 for object hashing | FUN_1801ab8c0 full canonical xxHash64 | Mirror or use a different fingerprint (xxHash64 is library, no DMCA issue) |
| No embedded Luau VM | Potassium is thin — rides host VM | Our clone must do the same — no embedded VM, work via cb-install |
| XOR-0xC4 covers constant tables not just strings | §6.1–6.3 | Phase-C post-link pass widens to `.rdata` constants referenced from obfuscated-deref sites |
| cb.preresume = scheduler tick | §5.3: 12-state machine | Our preresume handler is a small 1-2 state machine (just push L once); don't replicate the 12 states, replicate the SHAPE (switch on gS+0x738 or an own equivalent) |
| `AUTH=<token>` env-var prefix | §6.1 | Loader passes license/auth token via `SetEnvironmentVariableA` — matches the `corvus_external/` loader+licence plan |

## 9. Non-overlap check

- Fork F14 owns UNC string inventory. F15 only decoded 2 strings here (`"AUTH="` + status LUT pointer-table), both to establish XOR-C4-covers-constants finding. Full string inventory is F14's.
- Fork A owns PE directory decode. F15 stayed inside already-known-public offsets.
- Fork D owns cb-install trio backward walk. F15 only extended forward 1 level (what's installed) to prove the "no Luau VM" negative.

## 10. Target cleanup
Binary closed by REA session-pool eviction mid-work (other parallel forks contend the same Ghidra session). All byte citations in this doc are from reads taken in THIS fork's active session.

---
**Verdict:** Potassium is a Luau VM *client*, not a Luau VM *host*. For CorvusExec Phase-C: our clone must stay as thin (no embedded VM), but should mirror Potassium's hash+XOR-C4 obfuscation discipline across constant tables.
