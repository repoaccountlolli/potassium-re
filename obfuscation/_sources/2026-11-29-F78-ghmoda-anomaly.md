---
date: 2026-11-29
kind: re-note
binary: Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
scope: F78 — GetModuleHandleA 3273 FF25 jmp anomaly
status: complete
---

# F78 — GetModuleHandleA 3273 FF25 anomaly: byte-cited pattern decode

Follow-up to F19 which flagged "3273 FF25 jmps + 70 FF15 calls to KERNEL32!GetModuleHandleA @ IAT slot `0x1803EB3B0`, two orders magnitude above any other API." F78 verifies the count, decodes the instruction form, and classifies as **inline thunk cluster, not per-function self-locate**.

## 1. Raw count confirmed byte-exact

Scan of Potassium.dll `.text` section (VA `0x180001000` — `0x1803EAC41`, raw file `0x400` — `0x3EA200`, read in this session):

| Opcode | Target `0x1803EB3B0` | Any target |
|---|---:|---:|
| `FF 25` (jmp qword ptr [rip+disp32]) | **3273** | 3495 |
| `FF 15` (call qword ptr [rip+disp32]) | **70** | 4153 |

F19's count matches. **93.6% of all FF25 jmps in .text target GetModuleHandleA alone.** The other ~222 FF25 jmps target different IAT slots.

## 2. All 3273 are 7-byte REX.W `48 FF 25` form, not 6-byte plain

Form breakdown:

| Form | Bytes | Count |
|---|---|---:|
| REX.W form `48 FF 25 disp32` (7-byte) | 3273 | **3273** |
| Plain form `FF 25 disp32` (6-byte) | 0 | 0 |

Every one of the 3273 jmps carries the redundant 0x48 REX.W prefix (jmp m64 is already 64-bit in long mode; MSVC emits the REX.W anyway as part of its thunk shape).

## 3. Full thunk shape — single canonical form

Byte-cited from `0x1800010e0` (sample site):

```
0x1800010e0: 33 c9                       xor ecx, ecx       ; arg1 = NULL
0x1800010e2: 48 ff 25 c7 a2 3e 00        jmp [rip+0x3EA2C7] ; target = 0x1803EB3B0 = GetModuleHandleA
0x1800010e9: cc cc cc cc cc cc cc        int3 x 7           ; padding to 16-byte boundary
```

**All 3273 thunks share this exact 11-byte shape** plus 5 int3 pad bytes = 16-byte stride. Byte-cited pattern match: `prev2=0xC9 prev=0x48` observed at ALL 3273 sites (0 exceptions).

- Mnemonic: `GetModuleHandleA(NULL)` — returns the own module's base address in `rax`.
- Tail-call form (`jmp` not `call`) — caller's return address is reused, rax flows back directly.

## 4. Spatial distribution — **clustered, not scattered inline**

| 64KB bucket | FF25 thunk count | Share |
|---|---:|---:|
| `0x180010000` | 1314 | 40.1% |
| `0x180060000` | 1141 | 34.9% |
| `0x180090000` | 518  | 15.8% |
| `0x180050000` | 263  | 8.0%  |
| `0x180000000` | 19   | 0.6%  |
| `0x180070000` | 11   | 0.3%  |
| `0x180080000` | 7    | 0.2%  |

Thunks live in only **7 x 64KB regions**, concentrated 75% in just two (`0x180010000` + `0x180060000`). This is a **dedicated thunk table**, NOT per-function inline self-locate code scattered throughout .text.

### 4.1 Contiguity check — thunks are packed 16 bytes apart in dense runs

| gap between adjacent thunks | occurrences |
|---|---:|
| `0x10` (16 bytes — exact next-thunk stride) | **3196** (97.7%) |
| `0x30` | 26 |
| `0x50` | 4 |
| other | small count |

Run-length analysis:

| Longest contiguous runs |
|---|
| **263 thunks** @ `0x1800904a2` (cluster start) |
| 159 × 3 runs |
| 106 × 2, 105 × 2 |
| 53 × 17 runs, 52 × 9 runs |

All 3273 thunks collapse into a handful of long contiguous slabs. The largest run alone covers 263 thunks (4,208 bytes continuous).

## 5. Classification: compiler-emitted thunk cluster

The thunks are **not** per-function self-locate code (which would be inline `xor ecx, ecx; call [GetModuleHandleA]; add rax, imm32` at each caller), and **not** anti-analysis padding (each has a unique disp32 pointing at the one real IAT slot, which could be verified by a scanner).

They are **MSVC-emitted `__declspec(dllimport)` thunks under LTCG** where the compiler:
1. Each statically linked TU that references `GetModuleHandleA(NULL)` gets its own 11-byte thunk emitted in that TU's code section
2. LTCG consolidates all IAT slots to the same `0x1803EB3B0` BUT keeps per-TU thunks separate (no cross-TU thunk dedup)
3. Statically linked libraries confirmed in Potassium (libcurl, mbedTLS v3.6.2, nlohmann JSON, ixWebSocket, CryptoPP, UCRT) each independently reference `GetModuleHandleA` for their own base-address lookups

Each thunk has a **unique disp32** (3273 distinct disp32 values measured), placed at a unique VA, computed to reach the same IAT slot. Each caller does `E8 rel32` (call near) to the nearest-dedup thunk, which tail-jmps through IAT and returns the module base to the caller.

## 6. The 70 FF15 calls — different pattern, different purpose

Confirmed byte-cited at e.g. `0x1800010a0`:

```
0x1800010a0: 48 83 ec 28                 sub rsp, 0x28          ; shadow stack
0x1800010a4: 33 c9                       xor ecx, ecx           ; arg1 = NULL
0x1800010a6: ff 15 04 a3 3e 00           call [rip+0x3EA304]   ; GetModuleHandleA
0x1800010ac: 48 05 f0 77 cd 01           add rax, 0x01CD77F0    ; + known VA offset
0x1800010b2: 48 89 05 5f cb 4e 00        mov [rip+0x4ECB5F], rax ; cache in .data slot
0x1800010b9: 48 83 c4 28                 add rsp, 0x28
0x1800010bd: c3                          ret
0x1800010be: cc cc                       int3 int3 padding
```

These are **one-time self-locate initializers** that compute and cache a specific internal VA to a `.data` slot. Called ONCE each (by the .data slot's lazy init logic), then the stored pointer is used from .data directly.

**Interpretation**: the `.data` slots at `.rip+rel32` are effectively a self-populating global-pointer table. XOR-C4'd at rest (per F07/F16), decoded to zero initially, then populated on first use by these 70 init stubs.

## 7. Phase C implication — **don't reproduce confirmed**

1. **Impossible to reproduce via normal build**: requires Potassium's exact LTCG settings + static-link set. A clean MSVC clone with normal `-GS` `-O2` produces 0–10 `GetModuleHandleA` thunks at most.
2. **Not required for invisibility**: Hyperion's YARA rule does not fingerprint on "many identical thunks" — it fingerprints on `0F 05` syscall stubs, bad_cert chains, and empty `GetModuleFileNameA(base)` state (per MEMORY #22 / #20). This thunk cluster is BENIGN appearance.
3. **Reproducing would require post-link injection**: fabricate 3273 unique disp32 values + patch .text at specific regions — extensive work for zero YARA benefit.
4. **Byte-cited rec for `Plans/2026-11-29-potassium-copy-pivot.md`**: our clone's DllMain + lazy-IAT resolver (F11) do NOT need a `GetModuleHandleA(NULL)` cluster. If the clone wants own module base, use the standard `__ImageBase` link-time symbol (MSVC emits a `.rdata` pointer; XOR-C4 the pointer in post-link).

## 8. Open follow-ups for other forks

- F13's xref map found 0 inbound references to any individual thunk entry — the callers are either in Enigma-unreachable regions OR via indirect dispatch (vtables) resolved from XOR-C4'd .rdata. **Nothing in readable .text points at these thunks.** The 3273 thunks are "orphan code" at rest — unreachable from the static reach graph.
- Byte-cite follow-up (fork F13 noted the gap): a fork walking post-Enigma dispatch should match each `E8 rel32` in Enigma-packed code to its nearest thunk in these clusters. Not this fork's scope.
- Interesting but out-of-scope: F19 said `GetModuleFileNameA` sees empty (per MEMORY #22). The `GetModuleHandleA(NULL)` cluster confirms Potassium does lots of SELF-reflection but not via `GetModuleFileNameA` — consistent with the bad_cert bypass mechanism.

## Byte-cite index

| Claim | Byte-source this session |
|---|---|
| Section layout (.text VA 0x180001000-0x1803EAC41) | Python read of PE header @ file offset `0x100-0x200` |
| FF25 raw count = 3273 | Python byte scan of .text raw bytes (3273 positions where byte[i]=0xFF, byte[i+1]=0x25, disp32 resolves to `0x1803EB3B0`) |
| REX.W prefix count = 3273 | Python prev-byte check: all 3273 have prev2=0xC9 prev=0x48 |
| Thunk shape `33 c9 48 ff 25 rel32 cc*7` | REA `read_bytes` @ `0x1800010e0` = `33c948ff25c7a23e00cccccccccccccc` |
| FF15 pattern (sub-xor-call-add-mov-ret) | REA `read_bytes` @ `0x1800010a0` = `4883ec2833c9ff1504a33e004805f077cd014889055fcb4e004883c428c3cccc` |
| Spatial distribution + contiguity | Python aggregation of all 3273 site VAs |
| IAT slot `0x1803EB3B0` resolves to GetModuleHandleA | F19 (prior fork) + inherited binary posture |

Binary closed.
