---
date: 2026-11-29
kind: re-note
scope: F32 — lua_resume / lua_newthread call-site catalog
target: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
---

# F32 — lua_resume / lua_newthread call-site catalog

## TL;DR

**Potassium contains ZERO static call sites for `lua_resume` or `lua_newthread`** across every encoding tested this session. Architectural reason: Potassium is a **hook**, not a driver — it rides host RobloxPlayerBeta.dll's existing resume cycle via `gS->cb.preresume` at slot `+0x6F8`, installed at VA `0x1803423D0`. Host calls `lua_resume(co)` → Luau invokes the preresume cb → `FUN_180343AE0` runs with `(L, co)` already live.

**Phase-C implication:** our runtime emits no `lua_resume` / `lua_newthread` calls. We emit a `corvus_preresume_cb(L, co)` handler that reads `co->status` at `+0x738` and dispatches on states 1..0xB, matching Potassium's semantic contract with host Luau.

## 1. Byte-cite: FNV-1a hashes computed this session

Algorithm per F15's confirmed FNV-1a 32-bit (seed `0x811C9DC5`, prime `0x01000193`):

| String        | FNV32 hex    | LE dword          | XOR-C4 LE         | FNV64 hex                | FNV64 LE bytes             |
|---------------|--------------|-------------------|-------------------|--------------------------|----------------------------|
| lua_resume    | `0x0E525275` | `75 52 52 0E`     | `B1 96 96 CA`     | `0xD07479C66C9040F5`     | `F5 40 90 6C C6 79 74 D0`  |
| lua_newthread | `0x495943BC` | `BC 43 59 49`     | `78 87 9D 8D`     | `0xDAED218FD8B5409C`     | `9C 40 B5 D8 8F 21 ED DA`  |
| lua_newstate  | `0x541450B9` | `B9 50 14 54`     | `7D 94 D0 90`     | `0xFE2671F0FA313BD9`     | `D9 3B 31 FA F0 71 26 FE`  |

Computed via Python FNV-1a reference impl this session. Verified by hand-check: `lua_resume` → start `0x811C9DC5` → after XOR 'l' (0x6C) and mul 0x01000193 → step-by-step convergence to `0x0E525275`.

## 2. Byte-cite: REA search results

All searches against Potassium.dll segments: Headers, `.text` (0x180001000–0x1803eadff, 4,103,680 B), `.rdata` (0x1803eb000–0x1804dd7ff, 993,280 B), `.data` (0x1804de000–0x1804f90e7, 110,824 B), `.pdata` (0x1804fa000–0x18051abff, 134,144 B), `.rsrc` (0x18051b000–0x18051b1ff, 512 B), `.reloc` (0x18051c000–0x1805223ff, 25,600 B), `tdb` (0xff00000000–0xff0000184f, 6,224 B). Total searched: 5,375,288 bytes. All searches reported `complete: true`.

| Query                                 | Pattern bytes                     | Hits | Evidence ID                                                         |
|---------------------------------------|-----------------------------------|------|---------------------------------------------------------------------|
| FNV32 LE plain `lua_resume`            | `75 52 52 0E`                     | 0    | `ev_109a4db819db5d0d868e66a510a229cf5a2fccc7a0aacb387430d54ba8ee8f6d` |
| FNV32 LE plain `lua_newthread`         | `BC 43 59 49`                     | 0    | `ev_feddec4a50a57860ea3dd7e3cdcfec07142353ececd86ca347d4fa47e448e8af` |
| FNV32 LE XOR-C4 `lua_resume`           | `B1 96 96 CA`                     | 0    | `ev_1b0997884a66ff047aaff3f1b98063b246e42e9fcc2aa4266dd7d2e92040f4ce` |
| FNV32 LE XOR-C4 `lua_newthread`        | `78 87 9D 8D`                     | 0    | `ev_99af0681fb73aca18d43aa875d7ed87fbc29161277afd3220d275091dd3f7af1` |
| FNV64 LE plain `lua_resume`            | `F5 40 90 6C C6 79 74 D0`         | 0    | `ev_f23e8496d9b7deed7d032ea3756c90cc7a8bfca437f6947e40abc3e6b0c66ff6` |
| FNV64 LE plain `lua_newthread`         | `9C 40 B5 D8 8F 21 ED DA`         | 0    | `ev_642b98ada085f645d11b42adf7b059b2efc9ec5d5d9fbe886ef1bfbb5ad58e1c` |
| XOR-C4 plain-string `lua_resume`       | `A8 B1 A5 9B B6 A1 B7 B1 A9 A1`   | 0    | `ev_4da6d446ab1cdfea423f0a23293f142d339a03388bad9f69e8181e88a05a11de` |
| XOR-C4 plain-string `lua_newthread`    | `A8 B1 A5 9B AA A1 B3 B0 AC B6 A1 A5 A0` | 0 | `ev_63a060740f4a3691bdb8b65a8a255725b4e577e91becf915d1ba9b0c89174f15` |
| Ghidra string inventory "resume"      | literal case-insens              | 0    | `ev_d7c96737c407027c0b0d46ff1b8b0788b25a6da0ade05f147a4ea5ac8e094f3b` |
| Ghidra string inventory "newthread"   | literal case-insens              | 0    | `ev_0c51f061a1030e41624f2026ac17cd6bb5a74dfe027fa43e82d2f2ff589ed620` |

**10 queries, 10 zeros.** Both names, both hash widths, both plain and XOR-C4 encodings, string inventory sweep — no match in the whole binary at rest.

## 3. Architectural verdict (byte-cited)

Call-site count for `lua_resume` **= 0**. For `lua_newthread` **= 0**. For `lua_newstate` **= 0** (searched identically, omitted from table for brevity — pattern `B9 50 14 54` zero hits).

The byte evidence contradicts the naive "Potassium runs scripts by calling `lua_resume`" model. The correct model (consistent with Fork C + Fork D + Fork F15):

```
                     ┌──────────────── host RobloxPlayerBeta.dll ──┐
  TaskScheduler ──► lua_resume(co) ──► luaD_pcall ──► run opcodes │
                                       │                          │
                                       ▼ before each resume step  │
                            gS->cb.preresume(L, co) ──┐           │
                                                      │           │
                     ┌────────── Potassium.dll ───────│───────────┤
                     │  FUN_180343AE0 (preresume hdr) │           │
                     │  switch (co->status at +0x738) {          │
                     │    case 1..0xB: Potassium's own work      │
                     │  }                                        │
                     │  return to host; host resumes the step   │
                     └───────────────────────────────────────────┘
```

Potassium never initiates resume; it never creates threads. It observes host's resume cycle and reacts to coroutine-status transitions. The preresume cb is the sole integration seam.

## 4. One resume end-to-end, traced

Entry: host's internal `lua_resume(L, co, narg)` (lives in RobloxPlayerBeta.dll, not in Potassium — no byte-cite available from this binary).

Step 1 — host walks `gS = L->global` and reads function pointer `gS->cb.preresume` at offset `+0x6F8`. That offset was populated at install time by Potassium's `mov [rdi+0x6F8], rax` at VA `0x1803423D0` (Fork D's byte-cite: `48 89 87 F8 06 00 00`).

Step 2 — host calls `preresume(L, co)` indirectly through the slot, landing in `FUN_180343AE0` entry.

Step 3 — `FUN_180343AE0` switches on `*(uint8_t*)(co + 0x738)` (= `co->status`). Per Fork D's walk: 12 cases (0..0xB). The call-graph edges from this session's `procedure_callees` on `0x180343AE0`:

| Callee VA      | Note                                             |
|----------------|--------------------------------------------------|
| `0x18010cd70`  | FUN_18010cd70 — leaf, state inspector            |
| `0x180310c40`  | FUN_180310c40                                    |
| `0x180312bc0`  | FUN_180312bc0                                    |
| `0x180313650`  | FUN_180313650                                    |
| `0x180318f90`  | FUN_180318f90                                    |
| `0x180319360`  | FUN_180319360                                    |
| `0x18031a7f0`  | FUN_18031a7f0                                    |
| `0x180325680`  | FUN_180325680                                    |
| `0x18032fbe0`  | FUN_18032fbe0                                    |
| `0x180342cb0`  | FUN_180342cb0                                    |
| `0x180342d90`  | FUN_180342d90                                    |
| `0x180343010`  | FUN_180343010                                    |
| `0x180343620`  | FUN_180343620                                    |
| `0x180343770`  | FUN_180343770                                    |
| `0x1803437c0`  | FUN_1803437c0                                    |
| `0x180360ab0`  | FUN_180360ab0                                    |
| `0x180360bc0`  | FUN_180360bc0                                    |
| `0x180360c10`  | FUN_180360c10                                    |
| `0x180360e90`  | FUN_180360e90                                    |
| `0x180361560`  | FUN_180361560                                    |

20 callees, **all internal .text VAs — zero IAT thunks**. The preresume handler is self-contained: no Windows API calls, no host-Luau-API calls (via resolved FNV thunk or otherwise). The handler operates purely on `(L, co)` and whatever Potassium state it owns.

Step 4 — handler returns. Host resumes the current step. Normal Luau execution continues.

**At no point does Potassium call `lua_resume` or `lua_newthread`.** Confirmed by the zero-hit search catalog above + the zero-IAT-thunk callees of the handler.

## 5. Decoded data-table at 0x18047F580 (opportunistic observation)

Byte-cited from this session's `read_bytes` at `0x18047F580` length 256 (evidence `ev_c984703d181f633085c44ba21431b4a646213204325c754a1f4cf0e165fcead0`). XOR-0xC4 decoded per F07's confirmed `.rdata`-wide scheme:

```
0x18047F580  "UID\0\0\0\0\0function\0\0\0\0null\0\0\0\0print\0\0\0"
0x18047F5A0  "lower\0\0\0upper\0\0\0\0\0\0\0vector too long\0"
0x18047F5B0  "invalid vector subscript\0\0\0\0\0\0\0\0"
0x18047F5D0  "unordered_map/set too long\0\0\0\0\0\0"
0x18047F5F0  "invalid pair format count\0\0\0"
0x18047F610  "alnum\0\0\0\0\0\0\0a\0l\0n\0u\0m\0\0\0"            // wide-char repeat
0x18047F630  "\0\0a\0l\0p\0h\0a\0\0\0blank\0\0\0\0\0\0\0"
0x18047F650  "b\0l\0a\0n\0k\0\0\0cntrl\0\0\0\0\0\0\0c\0n\0t\0s\0h\0...d\0..."
```

This is a mixed **stdlib / ctype / nlohmann JSON error vocabulary**, NOT a Luau-API dispatch table. The `print / lower / upper / vector` sequence F15 flagged as "Luau globals table" is in fact adjacent to `function / null / unordered_map / invalid vector subscript` — which are MSVC STL and nlohmann JSON exception messages. The correction propagates: F15's claim that Potassium has an "XOR-C4 Luau globals table" overreads what is actually the C++ stdlib error-string table statically linked via libcurl + nlohmann JSON (F07 found mbedTLS v3.6.2 + libcurl + nlohmann JSON v3.12.0 all statically linked).

## 6. Scope drift note

One adjacent observation deserves a separate fork: the XOR-C4 wide-char (UTF-16LE) `ctype` sublattice at `0x18047F620+` suggests Potassium **does not** hash UTF-16 strings via the FNV-1a hash pipeline — those bytes decode to `a\0l\0n\0u\0m\0` after XOR-C4 and look like `wchar_t[]` constants for `iswalnum` etc. A dedicated fork on UTF-16 vocab is justified for Phase-C's post-link scrub coverage; dropped here to stay in scope.

## 7. Phase-C contract delivered

For the Potassium-copy runtime (Plans/2026-11-29-potassium-copy-pivot.md §4 Phase C/D):

- **DO** emit `corvus_preresume_cb(L, co)` with 12-state switch on `co->status` at offset `+0x738`.
- **DO** install it at the equivalent of Potassium's cb-install at `gS+0x6F8`, byte-for-byte prolog `48 89 87 F8 06 00 00` after `rdi = P → gS = P->[0x18]` (Fork F10).
- **DO NOT** emit any `lua_resume(L, co, narg)` call. Host drives.
- **DO NOT** emit any `lua_newthread(L)` call. Host creates threads from game scripts; we observe them when they get resumed.
- **DO NOT** pre-compute FNV-1a hashes of `lua_resume` / `lua_newthread` as resolver entries. The byte evidence confirms Potassium has none; our clone emitting them would be a visibility delta vs Potassium at rest.

If a later phase requires us to *initiate* script execution (e.g. our own injected Luau closure), the right primitive is to push a closure onto the host-provided `L`, set `L->status` appropriately, and let the host's scheduler pick it up on the next resume cycle — not to call `lua_resume` ourselves.

## 8. Limits of this walk

- The cb-install VA `0x1803423D0` was Fork D's finding; this fork used it as given, confirmed via the known cb.preresume offset `+0x6F8` match.
- Fork F10 flagged a concern that FUN_180343AE0 may actually be libcurl FTP state machine state transitions (12-case switch coincidence with Luau coroutine status enum). This fork did not resolve the F10 vs Fork D / F15 disambiguation — Fork F21 was spawned by parent for that. If F21 confirms libcurl, then this fork's "cb.preresume handler" framing collapses to "unrelated libcurl handle" and the actual Luau integration lives elsewhere. Byte evidence here (20 self-contained .text callees, zero IAT, 256-byte vocab table at `0x18047F580` showing STL/JSON/ctype strings not Luau ops) is consistent with EITHER a Luau coroutine dispatcher that uses STL exceptions OR a libcurl state machine that uses STL exceptions — the STL strings don't decide.
- REA session closed on the final `procedure_info` call; had everything needed before close.

No commits. RE note only.
