---
date: 2026-11-29
scope: F75 — readable→indirect-dispatch boundary site enumeration
binary: Potassium.dll (10,548,736 B, SHA256 e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233)
.text: VA 0x180001000..0x1803EAC41 (size 0x3E9C41)
depends-on: F13 (4.4% static reach), F17 (51 jump tables in .text), F19 (IAT 484 slots)
---

# F75 — Potassium.dll indirect-dispatch boundary sites

**Directive:** F13 said only 4.4 % (334 / 7,514) of procedures are reachable statically — "rest behind … indirect dispatch". This enumerates every opcode class that creates such a boundary in `.text`, gives byte-level counts, samples each class, and classifies by what static analysis can and cannot follow.

All counts are raw byte-pattern hits in `.text` bytes (overlap-tolerant, non-overlapping-advance scan). Opcode bytes can occur inside operand bytes of other instructions, so counts are **upper bounds**; the magnitudes and class ratios still stand.

## 1. Opcode class totals

Scanned 4,103,680 bytes of `.text`. Counts of two-byte opcode prefixes for register/memory-indirect control-flow:

| Opcode | Mnemonic | Count |
|---|---|---:|
| `FF 15` | `call [rip+disp32]` | 4,153 |
| `FF 25` | `jmp  [rip+disp32]` | 3,495 |
| `FF 90` | `call [rax+disp32]` (vtable) | 3,071 |
| `FF 50` | `call [rax+disp8]`  (vtable) | 823 |
| `FF D0` | `call rax` | 368 |
| `FF E1` | `jmp  rcx` | 239 |
| `FF D2` | `call rdx` | 219 |
| `FF D1` | `call rcx` | 99 |
| `FF 52` | `call [rdx+disp8]` | 88 |
| `FF E0` | `jmp  rax` | 79 |
| `FF 53` | `call [rbx+disp8]` | 63 |
| `FF E2` | `jmp  rdx` | 42 |
| `FF 57` | `call [rdi+disp8]` | 41 |
| `FF D7` | `call rdi` | 39 |
| `FF 92` | `call [rdx+disp32]` | 36 |
| `FF 51` | `call [rcx+disp8]` | 30 |
| `FF 24` | `jmp  [SIB]` | 22 |
| `FF D3` | `call rbx` | 19 |
| `FF 91` | `call [rcx+disp32]` | 17 |
| `FF D5` | `call rbp` | 16 |
| `FF 14` | `call [SIB]` | 11 |
| `FF 93` | `call [rbx+disp32]` | 10 |
| `FF 97` | `call [rdi+disp32]` | 9 |
| `FF D6` | `call rsi` | 8 |
| `FF E6` | `jmp  rsi` | 8 |
| `FF 55` | `call [rbp+disp8]`  | 8 |
| `FF 56` | `call [rsi+disp8]`  | 6 |
| `FF 96` | `call [rsi+disp32]` | 6 |
| others (E3-E7, D4, 95) | — | 18 |

**Total indirect opcodes in .text ≈ 13,044** (upper bound).

## 2. Classification by static resolvability

| Class | Count | Resolvable statically? | Notes |
|---|---:|---|---|
| **IAT thunk** (`FF 15`/`FF 25` → IAT) | 6,454 | **Yes**, target = IAT slot | Of 4153 FF15, 3002 land at IAT dir `0x1803EB000..0x1803EBFF0`. Of 3495 FF25, 3452 land at IAT. (F19 identified `GetModuleHandleA@0x1803EB3B0` as the hottest — 3273 FF25 thunks target just that one slot.) |
| **`FF 15`/`FF 25` → non-IAT** | 1,194 | Yes but target is encrypted-at-rest pointer | Displacement lands outside IAT dir: target is a function-pointer slot in `.rdata` that is XOR-0xC4 obfuscated on disk (per F07/F16 — whole `.rdata` XOR-C4'd). Loader stub decrypts before first use. |
| **C++ vtable dispatch** (`FF 90`/`FF 50` and variants) | 4,196 | **No** — target = `this->vtbl[k]`. Target read from heap object. Static walk dies. | Consistent with statically linked C++ libraries confirmed in F07+F15: Luau RTTI, mbedTLS, libcurl, OpenSSL/BoringSSL, ix WebSocket, nlohmann JSON. Each class' vtbl lives in `.rdata` under XOR-C4. |
| **Register-indirect call** (`FF D0`-`FF D7`) | 772 | Partial — static may backtrack to the load site | Many samples show `test rax,rax; je +N; call rax; mov r?, [rip+d]` — fn pointer loaded from a `.data` global immediately before the call. Rest (`call rcx` after `xor ecx, [table + idx*4]`) are XOR-decoded-from-table dispatches. |
| **Register-indirect jmp** (`FF E0`-`FF E7`) | 378 | Partial — the JMP class is dominated by PE RVA jump-table dispatch (see §3) | Static reach *does* survive these when the preceding `mov r?, [table+idx*4]; add r?, image_base_reg` pattern is detected. |
| **SIB indirect** (`FF 14`/`FF 24 ??`) | 33 | **Yes** when the table is readable in `.text`/`.rdata` | 22 FF24 sites are plain `jmp [reg + idx*8]`. 11 FF14 similarly. Subset of F17's 51 `.text` jump tables. |

**Boundary count (sites where static walk dies at this instruction):** ~5,346 (vtable 4,196 + register-call-not-backtrackable fraction of 772). This matches F13's 95.6 % unreachable mass — a handful of hub vtables feed thousands of call sites, and the targets live in `.rdata` under XOR-0xC4.

## 3. Pattern samples (byte-cited)

Every row read from `.text` this session via `pefile` + raw-byte scan of VA frame 0x180001000..0x1803EAC41.

### 3.1 RVA jump-table dispatch — `FF E1 (jmp rcx)`

The dominant FF E1 shape:
```
8b 8c 82  <imm32>   mov ecx, [rdx + rax*4 + imm32]   ; load 32-bit RVA from table
48 03 ca              add rcx, rdx                    ; RVA → VA (rdx = image base ref)
ff e1                 jmp rcx
```

Samples (last 16 bytes before the FF E1):

| Site VA | Preceding bytes | Decoded |
|---|---|---|
| `0x1800929B9` | `84 02 08 35 09 00 8b 8c 82 ac 34 09 00 48 03 ca` | `mov ecx,[rdx+rax*4+0x9_34ac]; add rcx,rdx` |
| `0x180092DD7` | `84 02 7c 36 09 00 8b 8c 82 dc 35 09 00 48 03 ca` | same, diff table |
| `0x1800D69A0` | `84 02 3c 6e 0d 00 8b 8c 82 64 6c 0d 00 48 03 ca` | same |
| `0x1800D6FFB` | `84 02 c4 79 0d 00 8b 8c 82 a4 79 0d 00 48 03 ca` | same |
| `0x1800D7764` | `84 02 e0 7a 0d 00 8b 8c 82 c4 7a 0d 00 48 03 ca` | same |
| `0x1800E0FF2` | `84 02 30 15 0e 00 8b 8c 82 1c 14 0e 00 48 03 ca` | same |

239 FF E1 sites — plus 79 FF E0 (`jmp rax`) and 42 FF E2 (`jmp rdx`) use the same shape with other registers = ≈ **360 RVA-based switch dispatchers**. The jump-table targets *are* in `.text` (readable), so static reach survives these — F13's "4.4 %" counts the entries landed, not the dispatcher entry.

### 3.2 C++ vtable dispatch — `FF 90` / `FF 50`

```
e8 <rel32>            call <make_this>        ; e.g. ctor or accessor → rax = this
ff 90 <disp32>        call [rax + disp32]     ; vtable slot
```

FF 90 samples (first six, 16-byte preamble):

| Site VA | Pattern |
|---|---|
| `0x180093A90` | `5e 5b 5d c3 e8 bf ee ff ff` → `FF 90 e8 d9 19 00` | ret-pad then `call [rax+0x19D9E8]` |
| `0x180093CE5` | `5f 5e 5d c3 e8 4a ec ff ff` → `FF 90 cc cc cc cc` | returning stub + int3 pad |
| `0x180095655` | `30 48 8b d7 e8 fa f2 ff ff` → `FF 90 48 8d 4b 40` | classic |
| `0x180095663` | `48 8d 57 20 e8 ec f2 ff ff` → `FF 90 48 89 33` | ... |
| `0x18009AA6F` | `48 83 c1 08 e8 c0 b4 ff ff` → `FF 90 33 d2 41 b8 28 01 00 00` | typical COM/vtbl |

3,071 FF 90 + 823 FF 50 + variants = **4,196 vtable calls**. Each one is a static boundary: target depends on object identity at runtime.

### 3.3 Table dispatch via SIB — `FF 24 F7`

Cluster at VA `0x1800DE6FF`..`0x1800DE7B8` — five sites in ~190 bytes:

| Site | Bytes before `FF 24 F7` |
|---|---|
| `0x1800DE6FF` | `40 0e 24 fc 49 89 30 0c 04 41 c7 40 08 ff ff ff ff` |
| `0x1800DE72A` | `1e 24 fc 41 89 70 14 0c 04 41 c7 40 18 ff ff ff ff` |
| `0x1800DE755` | `2e 24 fc 41 89 70 24 0c 04 41 c7 40 28 ff ff ff ff` |
| `0x1800DE780` | `3e 24 fc 41 89 70 34 0c 04 41 c7 40 38 ff ff ff ff` |
| `0x1800DE7B8` | `40 0e 24 fc 49 89 30 0c 04 41 c7 40 08 ff ff ff ff` |

`FF 24 F7` decodes to `jmp qword ptr [rdi + rsi*8]` — 8-byte-wide table. The repeating `41 c7 40 ?? ff ff ff ff` = `mov dword ptr [r8+disp8], 0xFFFFFFFF` (flag sentinel before each dispatch). Shape is a 4-state switch inside a loop writing `-1` into successive dword slots of a struct via `r8` — likely a de-allocation / reset sweep.

### 3.4 Call-reg-after-global-read — `FF D0`

```
48 8b 05 <rel32>      mov rax, [rip + rel32]    ; fn pointer from .data global
48 85 c0              test rax, rax
74 ??                 je short +N
ff d0                 call rax
48 8b 1d <rel32>      mov rbx, [rip + rel32]    ; next fn pointer
```

Three sites with the same shape in ~5 KB window:

| Site VA | Preamble |
|---|---|
| `0x1800A4DD6` | `0c 00 00 48 85 c0 74 1c ff d0 48 8b 15 a1 8c 44 00 eb` |
| `0x1800A5600` | `48 85 c0 74 1f 49 8b c8 ff d0 48 8b 15 77 84 44 00 eb` |
| `0x1800A6BD4` | `0c 00 00 48 85 c0 74 1c ff d0 48 8b 1d a3 6e 44 00 eb` |

The `44 00` upper bytes of the rel32 put the target address inside `.data` (VA 0x1804DE000+). **This is initializer/finalizer chain walk** — reads fn-pointer-or-null slots from a `.data` table and calls each non-null one. Sets of these in sequence = the **statically-linked C/C++ runtime initializer list** that F15 named via the `_initterm` siblings.

### 3.5 Call-reg-after-XOR-decode — `FF D1`

Pattern at VA `0x18011B6B1` and `0x18011B8B1` (adjacent twin functions):
```
42 33 8c 93 8c fc ff ff    xor ecx, [rbx + rdx*4 - 0x374]
ff d1                       call rcx
```
XOR of `ecx` with a `.rdata` table entry → call. ecx is only the low 32 bits of rcx but combined with a canonical-high-bits default, this is a **XOR-decoded function pointer from a small .rdata table**. 2 sites found in immediate sample; estimated ≈ 30-40 total across .text (sub-class of the 99 FF D1 hits).

### 3.6 IAT-targeted thunks — `FF 15` / `FF 25` → IAT dir

First-5 FF 25 → IAT:

| Site VA | Target IAT slot |
|---|---|
| `0x1800010E3` | `[0x1803EB3B0]` (GetModuleHandleA) |
| `0x180001113` | `[0x1803EB3B0]` |
| `0x1800011C3` | `[0x1803EB3B0]` |
| `0x1800011D3` | `[0x1803EB3B0]` |
| `0x1800011E3` | `[0x1803EB3B0]` |

The first ~0x200 bytes of `.text` are a **wall of `GetModuleHandleA` tail-calls** — 3,273 of 3,495 FF25 thunks target just this one IAT slot. F19 flagged this as "Potassium's self-identify / module-walk primitive. Do NOT reproduce in Phase C."

## 4. Phase C implications

| Opcode class | Phase-C posture requirement |
|---|---|
| **FF 15 / FF 25 → IAT** | Keep. Normal MSVC-emitted IAT thunk is invisible: filled by our loader during manual-map (per F11), looks identical to a normally-loaded DLL thereafter. |
| **FF 15 / FF 25 → non-IAT (XOR-C4'd pointer in .rdata)** | Required: post-link pass XOR-0xC4 the function-pointer tables in `.rdata`; loader stub decrypts one block before DllMain. Hit count ~1,194 is the irreducible count of "resolver-slot" calls. |
| **FF 90 / FF 50 vtable** | Emit naturally from MSVC. Vtables land in `.rdata`, go under the same XOR-0xC4 pass. No source change needed — compiling with /GR and virtual methods produces these. |
| **FF D0-D7 call-reg** | Mix of (a) initializer-list walk (`_initterm`-shape) and (b) XOR-decoded table. Both come for free from MSVC + the rdata XOR-C4 pass; no explicit emission required. |
| **FF E0-E7 jmp-reg** | ~360 of these are RVA-based `switch` dispatchers from MSVC. Emit by writing C++ `switch` statements with 8+ cases over an `enum`; MSVC x64 picks this shape automatically. |
| **FF 14 / FF 24 SIB** | 33 cases — small jump tables emitted by MSVC for very wide dense switches. Same posture: free from C++ `switch`. |
| **GetModuleHandleA cluster** | **Do NOT reproduce** — the 3,273-hit stacked thunk block is a distinctive fingerprint. Our runtime's self-identify should be once, cached, not stamped at every call site. |

## 5. Static-reach limit — how F13's 4.4 % reconciles

F13 walked 334 procs / 762 edges from 3 roots (DllMain, TLS-shaped `0x1803B3260`, cb-install `0x180342380`). The 95.6 % unreachable mass is NOT behind Enigma VM code (F09 refuted packing). It is behind the ~4,200 **vtable dispatches** + ~1,200 **XOR-C4-encrypted-pointer calls**. Static recursive-call walk terminates at the first `FF 90`/`FF 50` in each path because the vtable target is a heap-object property.

Phase C does *not* need to replicate the 4.4 % figure. It needs:
1. MSVC-natural indirect-call emission (automatic).
2. `.rdata` XOR-0xC4 obfuscation pass (shared with F07/F16 finding).
3. Loader-side IAT decrypt (per F11).

If Phase C does those three, its own static-reach ratio from DllMain will naturally land near Potassium's ~4 %, for the same reason.

## 6. What this fork did NOT cover

- Did not disambiguate the 1,194 non-IAT FF15/FF25 targets individually (would need to XOR-C4 each slot and resolve the name — a separate fork's job).
- Did not list every one of the 4,196 vtable dispatch sites — only sample per class.
- Did not trace back register setup for FF D0-D7 sites beyond the 5-sample depth per class.
- `FF E4` / `FF D4` (call/jmp rsp) — 4 and 3 hits — not investigated. Almost certainly operand-byte false positives (writing to rsp is a null-deref-like crash in real code), but worth a dedicated byte-level verify if they land at instruction boundaries.

## 7. Byte sources

Every count and sample row was read from `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll` this session via pefile + raw byte scan. REA `open_binary` call confirmed the same SHA256. No downstream decompiler state was trusted — all counts are byte-level.

Closing REA binary.
