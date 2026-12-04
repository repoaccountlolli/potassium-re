---
date: 2026-11-29
kind: re-note
scope: F13 — function-to-function xref map (readable callers/callees)
target: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
status: complete
---

# F13 — Potassium function xref map

## 0. Method & coverage

Potassium.dll has **7,514 Ghidra-recognised procedures**. The readable call graph is harvested via `mcp__rea__get_call_graph` from every static-visible entry point reported to this session:

| Root VA | Role | Nodes reached | Edges |
|---|---|---:|---:|
| `0x1803d7190` | DllMain (MSVC `__scrt_dllmain_crt_thunk`) | 98 | 190 |
| `0x1803b3260` | TLS callback (containing TLS raw-data VA `0x1803b3418`) | 183 | 476 |
| `0x180342380` | cb-install containing proc (holds `mov [rdi+0x6F8], rax` @ `0x1803423D0`) | 66 | 99 |
| **Union (dedup)** | | **334** | **762** |

**Coverage ceiling:** readable static reach from these 3 roots touches 334 / 7,514 ≈ **4.4 %** of Ghidra's procedure universe. The other ~95.6 % is reached only via:
- Indirect calls (CFG-dispatched vtables, computed JMP/CALL that Ghidra marks "unresolved")
- Code whose prologue only runs *after* Enigma unpack rewrites it in memory
- CALL instructions emitted from Enigma's own packed shell

This is the exact profile ground-truth §2 predicted: Potassium's authored-at-rest static code is a thin pre-unpack layer; everything semantic is behind the Enigma boundary.

**Caveats** (REA/Ghidra):
- Ghidra "procedure_callees" partial-coverage warnings flag unresolved indirect calls; the edge count is a **lower bound** on true callees.
- Thunks (single-instruction `JMP qword ptr [IAT]`) are classified as procedures. They inflate in-degree counts for the IAT thunk layer.
- The cb-install **userthread** site at `0x18034C2DF` and **interrupt** site at `0x18034C2E6` are **NOT inside a Ghidra-recognised procedure** (`resolve_containing_procedure` → `not_in_procedure`). Those install bytes live inside unanalyzed `.text` that Ghidra treats as data/padding — reachable only via Enigma-emitted indirect flow. The preresume site at `0x1803423D0` IS inside proc `0x180342380`, hence its presence in the readable graph.

Ground-truth consume: posture file `2026-11-29-posture-ground-truth.md` §7 supplies install-site bytes; F12 supplies the procedure roster (not re-listed here).

## 1. Roots (readable xref graph)

Procedures with **zero** inbound edges across the 334-node union:

| Root | Out-degree | Identity |
|---|---:|---|
| `0x1803d7190` | 2 | **DllMain shell** — `call 0x1803d74e0` then tail `jmp 0x1803d7050` |
| `0x1803b3260` | 6 | **TLS callback body** — called by Windows loader before DllMain |
| `0x180342380` | 10 | **cb-install containing proc** — holds `mov [rdi+0x6F8], rax` at offset +0x50 (`0x1803423D0`) |

That the cb-install proc is a readable root with no inbound caller **confirms the ground-truth claim that the P→gS producer is unresolved at rest**: whoever calls `0x180342380` with a valid `P=rdi` only exists in Enigma-unpacked code.

## 2. Top-20 in-degree hubs (byte-cited identities)

Each row's identity confirmed from `procedure_assembly` this session.

| Rank | VA | in | out | Identity (byte-cited) |
|---:|---|---:|---:|---|
| 1 | `0x1803d6420` | 46 | 1 | **`__security_check_cookie`** — `CMP RCX,[0x1804decc0]; JNZ report; ROL/TEST/ROR; RET; JMP __report_gsfailure`. Runtime stack-cookie verifier at function epilogue. SecurityCookie VA matches posture §4. |
| 2 | `0x18036d3b0` | 43 | 0 | **memset-0 helper** — `TEST RDX,RDX; JZ end; MOV [RSP],RDI; XOR EAX,EAX; MOV RDI,RCX; MOV RCX,RDX; REP STOSB; RET`. Standard MSVC compiler-generated `memset(p,0,n)`. |
| 3 | `0x1803d76b8` | 38 | 0 | **IAT thunk → `[0x1803eb958]`** — single `JMP qword ptr [0x1803eb958]`. Most-called readable import (identity gated on Fork A's IMPORT decode). |
| 4 | `0x1803c58a0` | 28 | 3 | **Log function (short)** — `/GS`-protected, 0x200-byte stack buffer, calls IAT `[0x1803ebe88]` (vsnprintf-shape), appends `\n` + `\0`, dispatches via `[RCX+0x28]` vtable with `[RCX+0x30]` as `this`. Virtual-dispatch logger. |
| 5 | `0x1803d76c4` | 21 | 0 | **IAT thunk → `[0x1803eb948]`** — second-most-called import. |
| 6 | `0x1803c59b0` | 16 | 2 | **Log function (status code variant)** — `/GS`-protected, loads 32-bit status code from arg, formats via vsnprintf, dispatches via same `[RCX+0x28]` vtable as hub #4. Error-with-code logger. |
| 7 | `0x18036d3d0` | 13 | 0 | **memset-and-tail-call** — `REP STOSB` then `JMP qword ptr [0x1803ebb98]` (IAT: likely `memcpy`/`RtlMoveMemory` pass-through). |
| 8 | `0x180092930` | 13 | 0 | **`abort`-ish terminal** — `LEA RCX,[0x180435cd8]; CALL [0x1803eb3e8]; INT3`. The IAT slot is a no-return abort/terminate; message string at `0x180435cd8`. |
| 9 | `0x180095540` | 13 | 2 | **`operator new` / aligned allocator** — size==0 → NULL; size<0x1000 → tail-jmp `0x1803d6440` (basic malloc); size≥0x1000 → `+0x27`, align up to 0x20, store original at `[rax-8]`, throw via `0x180092890` on overflow or `INT 0x29` on NULL. |
| 10 | `0x1803d64a0` | 12 | 0 | **Thunk-bounce** — `JMP 0x1803d6490`. Short-range forwarder, likely a hot-patch landing. |
| 11 | `0x1803c5030` | 12 | 2 | **Hexdump logger** — `/GS`-protected, 0x200-byte buffer, prints header via `sprintf` (`0x1800fc380`), then 16-bytes-per-row hex + printable-ASCII sidebar (`0x20 <= byte <= 0x7E` → byte, else `.`), dispatches via `[RCX+0x28]` vtable. Full buffer trace. |
| 12 | `0x180365890` | 12 | 0 | **XOR-decrypt buffer** — 64-byte unrolled SSE (`MOVDQU`/`XORPS`), then 8-byte, then byte-tail. Takes dst/src1/src2/offset/len. **Primary candidate for the XOR-0xC4-ish lazy string / IAT decryptor** (confirmation needs the C4 constant check at call sites — Fork E owns). |
| 13 | `0x1803988e0` | 11 | 4 | **Type-dispatched handler** — switch on `(R9D & 0xF000)` then `(R9D >> 0x10) & 0xFF`. Jumps through a vtable at `[0x1804deab0]` indexed by top-5-bits of a header dword. Buffer-processing / archive-decoding shape (handles tags `0x1000..0xA000`, `0x4D` ASCII tag). |
| 14 | `0x180092890` | 9 | 2 | **Throw helper** — builds exception record at `[RSP+0x20]` via `0x180092860`, loads type-info `[0x1804d8f68]`, no-return-tail-calls IAT thunk `0x1803d76ac` (`_CxxThrowException` or equivalent). |
| 15 | `0x1803d76be` | 8 | 0 | **IAT thunk → `[0x1803eb950]`** — 3rd most-called import. |
| 16 | `0x1803d76ac` | 5 | 0 | **IAT thunk → `[0x1803eb968]`** — marked `hasNoReturn=true`; the throw/abort destination used by hubs #8 and #14. Ghidra classes it as no-return. |
| 17 | `0x18031fbd0` | 5 | 1 | TLS-subtree allocator leaf; calls `0x18031fd40`. Appears 5× in cb-install subtree + once in DllMain subtree. |
| 18 | `0x180388b80` | 5 | 0 | **Constant-time memcmp** — XOR each byte pair, OR into R10D accumulator, fold upper/lower halves at end: `MOV EAX,R10D; MOVZX ECX,R10W; SHR EAX,0x10; OR EAX,ECX`. Classic MAC/hash-equality comparison that doesn't short-circuit. |
| 19 | `0x180325db0` | 5 | 0 | cb-install subtree leaf (ground-truth unresolved; likely table-driven helper). Partial-coverage note from Ghidra suggests 2 unresolved indirect callees. |
| 20 | `0x18011d9c0` | 5 | 0 | TLS-subtree utility (identity unresolved this pass; Fork F12 covers). |

## 3. Hub families & Phase C implications

### 3a. CRT/compiler runtime (hubs #1, #7, #16)
`__security_check_cookie` (46 callers), REP-STOSB memset variants (43 + 13), and the no-return throw thunk (5 → from hubs #8+#14 totalling 22 ultimate throw-sites). The compiler toolchain Potassium shipped with **enabled `/GS`** and emits standard MSVC exception machinery. Plan `Plans/2026-11-29-potassium-copy-pivot.md` §2 line "SecurityCookie = 0, remove via /GS-" would **remove** these 46 cookie-checks from CorvusExec — i.e. DIVERGE from Potassium's posture, not match it. Posture-exact clone keeps `/GS`. Hyperion YARA impact: unknown from this fork's data; Fork A's LoadConfig XOR-C4 decode supplies whether the cookie *value* is zeroed at rest (if yes, /GS-code-shape stays but loader skips cookie init, leaving the check as a no-op compare-against-garbage).

### 3b. Allocation / exception stack (hubs #9, #14, #8)
`operator new` (13) → `__CxxThrowException`-ish thunk via `_throw_bad_alloc` (9) → no-return IAT thunk (5). Clean C++ RAII trace. 9 throw-sites in the readable layer. Unusual for a "minimal DllMain" posture — suggests the TLS callback runs real C++ init before DllMain.

### 3c. Logging triad (hubs #4, #6, #11)
Three distinct log entry points, all `/GS`-protected, all dispatching through a `[RCX+0x28]` vtable with `[RCX+0x30]` as `this`:
- #4 `0x1803c58a0` — formatted line (28 callers)
- #6 `0x1803c59b0` — status-code line (16 callers)
- #11 `0x1803c5030` — hex-dump trace (12 callers)

Total 56 log-call sites in the readable startup graph. The `this`-pointer flows through nearly every subtree → this is a **log sink object** instantiated during TLS-callback init. Phase C/Phase E note: Potassium's print mechanism to F9 is DIFFERENT from this log triad (this writes to an object vtable, not to Luau VM). F9 print mechanism lives elsewhere (Fork E scope).

### 3d. Cryptography (hubs #12, #18)
XOR-decrypt buffer (`0x180365890`, 12 callers) + constant-time memcmp (`0x180388b80`, 5 callers). Both are **crypto-shape** — the XOR routine is the top candidate for the string/IAT decryptor (per ground-truth §3's XOR-0xC4 observation). Phase C must emit an equivalent XOR pass over its own on-disk-encrypted IAT/strings to match posture.

### 3e. IAT thunk layer (hubs #3, #5, #15, #16, + thunks `0x1803d76b2`, `0x1803d768e`, `0x1803d76fa`, `0x1803d7700`, `0x1803d76ee`)
The IAT thunk cluster is the entire Potassium-imports interface **as visible to static Ghidra**: 9+ thunks each resolving one IAT slot in the `0x1803eb*` range. These are the imports that survive into the DllMain-reachable path, i.e. the ones ground-truth §2 refers to as "7 XOR-C4 IAT APIs" — static count from this fork = **9 distinct thunks observed in-tree**, not 7. Fork A's IMPORT decode pairs each slot to its API name:

| Thunk VA | IAT slot | In-degree in F13 union |
|---|---|---:|
| `0x1803d76b8` | `[0x1803eb958]` | 38 |
| `0x1803d76c4` | `[0x1803eb948]` | 21 |
| `0x1803d76be` | `[0x1803eb950]` | 8 |
| `0x1803d76ac` | `[0x1803eb968]` | 5 (no-return) |
| `0x1803d76b2` | (not read this pass) | 3 |
| `0x1803d7700` | (not read this pass) | 2 |
| `0x1803d76fa` | (not read this pass) | 1 |
| `0x1803d768e` | (not read this pass) | 1 |
| `0x1803d76ee` | (not read this pass) | 1 |

Total thunk hits = 80 call-sites in the 762-edge readable graph ≈ **10.5 % of all edges land on an IAT thunk**. Phase C clone must either (a) match the same thunk count via equivalent delay-load XOR-C4 jump stubs, or (b) accept drift here if YARA doesn't see IAT thunks.

## 4. Edge list — top callers by out-degree

Format: `caller  ->  sorted unique callees`. Only the first 40 of 220 unique callers listed here; full table in `master_edges.txt` (762 edges) and `edges_by_caller.txt` in this fork's scratchpad for synthesis use.

```
0x1803a8b10  ->  0x180367c30 0x18036d3b0 0x18036d3d0 0x18036d7a0 0x18036db70 0x18036dc30 0x18036dc40 0x18036dee0 0x1803986c0 0x18039c610 0x18039c7e0 0x1803aa730 0x1803acaa0 0x1803ae960 0x1803aea00 0x1803c58a0 0x1803c59b0 0x1803cb390 0x1803d76c4 0x1803d7d20 0x1803d7dc0   [21]
0x1803aac70  ->  0x180365890 0x18036d3b0 0x18036d8b0 0x18036d990 0x18036db40 0x180388b80 0x180388fc0 0x180397d80 0x180398230 0x1803a4a30 0x1803aa470 0x1803aa6b0 0x1803b0590 0x1803c5030 0x1803c58a0 0x1803c59b0 0x1803d6420 0x1803d76b2 0x1803d76b8   [19]
0x1803ab900  ->  0x180365890 0x18036d3b0 0x18036d8b0 0x18036d990 0x18036db40 0x180397ff0 0x180398230 0x1803a4a30 0x1803b0180 0x1803b0590 0x1803c5030 0x1803c58a0 0x1803c59b0 0x1803d6420 0x1803d76b8   [15]
0x1803aa470  ->  0x18036d5b0 0x18036d6e0 0x18036d7a0 0x18036d890 0x18036d8a0 0x18036d990 0x18036dc30 0x18036dc40 0x18036dee0 0x18036dff0 0x180388d40 0x1803d6420 0x1803d76c4   [13]
0x1803d6ea0  ->  0x1803d65e0 0x1803d6630 0x1803d6670 0x1803d67f0 0x1803d6830 0x1803d68d0 0x1803d6e00 0x1803d74d0 0x1803d75a0 0x1803d75c0 0x1803d75d0 0x1803d7760 0x1803d7766   [13]
0x18036dc40  ->  0x18036d3b0 0x18036d3d0 0x18038e0a0 0x18038e0b0 0x18038fd30 0x18038fd40 0x180392350 0x180392360 0x180393170 0x180393180 0x180393cc0 0x180393cd0   [12]
0x1803b06a0  ->  0x1803ac3c0 0x1803ae6d0 0x1803aeb70 0x1803b01f0 0x1803b0660 0x1803b14a0 0x1803b18b0 0x1803c5030 0x1803c58a0 0x1803c59b0 0x1803d6420 0x1803d76b8   [12]
0x1803024b0  ->  0x18010cd70 0x180254520 0x180306500 0x180306600 0x180306680 0x180319070 0x180325e40 0x180328110 0x180328220 0x180328370   [10]
0x180342380  ->  0x180319360 0x18031c380 0x1803211d0 0x180324980 0x180360b70 0x1803610b0 0x180361ba0 0x180361c40 0x180362540 0x1803d6420   [10]
0x1801f57a0  ->  0x1801f4e50 0x1801f53a0 0x1801f54a0 0x1801f6630 0x1801f6880 0x1803d6420 0x1803d6440 0x1803d64a0 0x1803d81b8   [9]
0x1803610b0  ->  0x180313040 0x180318f90 0x18031c5e0 0x180325db0 0x180325e40 0x180330080 0x1803310f0 0x1803313c0 0x1803d6420   [9]
0x1803a4ec0  ->  0x180367c30 0x18036d3b0 0x18036d3d0 0x18036d7a0 0x18039c610 0x1803aa730 0x1803acaa0 0x1803aea00 0x1803d7d20   [9]
0x1803acae0  ->  0x1803acf40 0x1803ae960 0x1803af4d0 0x1803b0cd0 0x1803b1c80 0x1803c5030 0x1803c58a0 0x1803c59b0 0x1803d76b8   [9]
0x1803adf90  ->  0x18036d3d0 0x1803ad280 0x1803afa30 0x1803b06a0 0x1803b1160 0x1803c5030 0x1803c58a0 0x1803c59b0 0x1803d76be   [9]
0x1803af4d0  ->  0x1803ab900 0x1803acf40 0x1803b0cd0 0x1803b0e20 0x1803c5030 0x1803c58a0 0x1803c59b0 0x1803d6420 0x1803d76b8   [9]
0x1801f54a0  ->  0x180092890 0x180092930 0x180095540 0x1801f4b40 0x1801f6420 0x1801f6630 0x1803d58e0 0x1803d6420   [8]
0x18039ba10  ->  0x18036d3b0 0x18039bce0 0x18039d380 0x18039d3c0 0x18039eca0 0x18039ee00 0x18039ee80 0x1803d6420   [8]
0x1803a6b60  ->  0x18036d3b0 0x1803a8b10 0x1803ab820 0x1803ae610 0x1803ae960 0x1803aea00 0x1803cb390 0x1803d76c4   [8]
0x1803d6fb0  ->  0x1803d65e0 0x1803d6790 0x1803d67d0 0x1803d68d0 0x1803d6900 0x1803d6e10 0x1803d74d0 0x1803d7620   [8]
0x1801f50d0  ->  0x180094ad0 0x180094db0 0x18010cab0 0x18010cbc0 0x1801f5fd0 0x1803d5290 0x1803d6420   [7]
0x18036d7a0  ->  0x18036d3b0 0x18036d3d0 0x18038e0a0 0x18038fd30 0x180392350 0x180393170 0x180393cc0   [7]
0x180398230  ->  0x1803983c0 0x1803988e0 0x18039a670 0x18039b620 0x18039b700 0x18039d380 0x1803d76b8   [7]
0x18039a230  ->  0x18036d3b0 0x180388b80 0x18039a3e0 0x18039a670 0x18039a970 0x18039ac80 0x1803d6420   [7]
0x18039a970  ->  0x180365890 0x18036d3b0 0x180394730 0x1803988e0 0x180399d10 0x180399de0 0x1803d6420   [7]
0x18039af70  ->  0x180365890 0x1803988e0 0x18039b360 0x18039b4a0 0x18039b7b0 0x1803d76b8 0x1803d76c4   [7]
0x18039d780  ->  0x18036d3b0 0x180388b80 0x180388bc0 0x1803988e0 0x18039de50 0x1803d6420 0x1803d76c4   [7]
0x1803ac3c0  ->  0x1803a69b0 0x1803aac10 0x1803ae5a0 0x1803ae960 0x1803c58a0 0x1803c59b0 0x1803d76be   [7]
0x1801f4c40  ->  0x180095470 0x1801f4b40 0x1801f61b0 0x1801f6420 0x1801f64a0 0x1801f66a0   [6]
0x1801f64a0  ->  0x180092890 0x180092930 0x180095540 0x1803d64a0 0x1803d76b8 0x1803d76be   [6]
0x18036d6e0  ->  0x18038dfa0 0x18038fc50 0x180391140 0x180392240 0x180393010 0x180393ba0   [6]
0x18036dff0  ->  0x18038e100 0x18038fd90 0x180391250 0x180392440 0x180393290 0x180393d60   [6]
0x18038a360  ->  0x180367930 0x18036c220 0x18038a4a0 0x18038a5f0 0x18038a9e0 0x18038a9f0   [6]
0x18039b7b0  ->  0x180365890 0x18036d3b0 0x1803988e0 0x18039b4a0 0x1803d6420 0x1803d76b8   [6]
0x18039da60  ->  0x18036d3b0 0x1803988e0 0x1803d6420 0x1803d76b8 0x1803d76be 0x1803d76c4   [6]
0x1803aef90  ->  0x1803af4d0 0x1803c5030 0x1803c58a0 0x1803c59b0 0x1803d76b8 0x1803d76be   [6]
0x1803b3260  ->  0x18036d3d0 0x1803adf90 0x1803ae6d0 0x1803c58a0 0x1803c59b0 0x1803d76b8   [6]  ← TLS ROOT
0x180094ad0  ->  0x180092930 0x180095540 0x1803d64a0 0x1803d76b8 0x1803d76be   [5]
0x18010e2e0  ->  0x180092930 0x180095540 0x1803d64a0 0x1803d76b8 0x1803d76c4   [5]
0x1801f4fd0  ->  0x1801f45d0 0x1801f50d0 0x1801f6330 0x1801f6630 0x1803d81b8   [5]
0x1801f5e30  ->  0x180092890 0x180092930 0x180095540 0x1803d64a0 0x1803d76b8   [5]
0x1801f61b0  ->  0x180092890 0x180092930 0x180095540 0x1803d64a0 0x1803d76b8   [5]
```

Full 762-edge adjacency list and complete 220-caller grouped list persist in this fork's scratchpad (`master_edges.txt`, `edges_by_caller.txt`, `indeg.tsv`).

### 4a. DllMain subtree — root direct edges (depth 0–1)

```
0x1803d7190 → 0x1803d7050                       (MSVC CRT wrapper)
0x1803d7190 → 0x1803d74e0                       (attach-init call site)
0x1803d7050 → 0x1801f57a0                       (CRT one-time-init)
0x1803d7050 → 0x1803d6e40                       (CRT atexit table walker)
0x1803d7050 → 0x1803d6fb0                       (CRT fini list builder)
0x1803d74e0 → 0x1803d7050                       (back-call: tailcall to shared init)
0x1803d74e0 → (more depth-2 edges — see master_edges.txt)
```

### 4b. TLS callback subtree — root direct edges

```
0x1803b3260 → 0x18036d3d0                       (memset-and-forward)
0x1803b3260 → 0x1803adf90                       (log sink constructor-ish; 6 callees incl. log triad)
0x1803b3260 → 0x1803ae6d0                       (sibling log dispatcher)
0x1803b3260 → 0x1803c58a0                       (direct log call #4)
0x1803b3260 → 0x1803c59b0                       (direct log call #6, status-code variant)
0x1803b3260 → 0x1803d76b8                       (direct IAT thunk — top-3 import #1)
```
TLS callback's 6 direct callees include **3 of the 4 log hubs plus the top-called import**. The TLS callback is the init point where the log object is wired up — that explains why the logging triad dominates the hub set.

### 4c. cb-install containing proc — root direct edges

```
0x180342380 → 0x180319360                       (allocator/state init path)
0x180342380 → 0x18031c380                       (leaf helper)
0x180342380 → 0x1803211d0                       (leaf helper)
0x180342380 → 0x180324980                       (import pair wrapper)
0x180342380 → 0x180360b70                       (state helper)
0x180342380 → 0x1803610b0                       (9-callee workhorse — biggest child subtree)
0x180342380 → 0x180361ba0                       (leaf)
0x180342380 → 0x180361c40                       (IAT thunk call via 0x1803d76b2)
0x180342380 → 0x180362540                       (IAT thunk call via 0x1803d768e)
0x180342380 → 0x1803d6420                       (__security_check_cookie — proc IS /GS protected)
```

**The cb-install containing proc is `/GS`-protected** (it invokes `__security_check_cookie` at its own epilogue). This means the containing proc opens with the stock MSVC `RSP ^ cookie` prologue — adds a specific instruction signature our Phase-C clone must emit if it wants proc-level posture match: `MOV RAX,[0x…cookie…]; XOR RAX,RSP; MOV [RSP+N],RAX`.

## 5. Key structural findings

1. **Only 4.4 %** (334/7514) of Ghidra procedures are reachable from static entry points. The static startup body is tiny; everything else is behind Enigma / indirect dispatch.
2. **cb-install triangle is split** — preresume sits in a readable proc; userthread and interrupt sites sit outside any procedure boundary (unanalyzed bytes). Our Phase C must either (a) replicate this split by emitting the install bytes as naked inline asm in a region Ghidra won't analyse, or (b) accept drift (Hyperion YARA probably doesn't care about proc boundaries).
3. **Three independent log functions** dominate the readable surface (56 call-sites across #4+#6+#11). All dispatch through a shared vtable at `[this+0x28]` — this means an **early log sink object is instantiated during TLS-callback init**, before DllMain even runs. If we want posture match, our TLS CB must similarly build this object and route traces through it.
4. **`/GS` is ON** across the readable code. `__security_check_cookie` is the #1-called function (46 callers). Plan `Plans/2026-11-29-potassium-copy-pivot.md` §2 line "SecurityCookie = 0, remove via /GS-" is **posture-divergent**, not posture-matching. See §3a above.
5. **The XOR-decrypt routine** (`0x180365890`, 12 callers) is a SSE-vectorised multi-length XOR. Strong candidate for the lazy IAT/string decryptor. Fork A's IMPORT-descriptor decode must confirm whether 0xC4 is the key.
6. **9 distinct IAT thunks** account for ~10.5 % of all readable call-edges. The thunk pattern `JMP qword ptr [0x1803eb…]` lives in a tight 60-byte region near proc `0x1803d76ac`-`0x1803d7700` — a classic MSVC `ILT`-style import landing pad.

## 6. Scope limits of this fork

- No forward-walk from indirect-call target addresses reported in "unresolved" diagnostics — would need manual trace per call site.
- No backward walk from randomly-sampled "unreached" procedures to discover secondary entry roots. 7,180 unreached procs may contain additional readable islands behind indirect dispatch — Fork F12's roster is the next level of inventory.
- 25 top hubs identified; the long tail (chars < in-degree 3) left to Fork F12's roster (which already classifies by proc size/signature).
- Pseudo-code not pulled — this fork is edges, not semantics. Fork B (DllMain reach) and Fork D (cb-install walk) have the depth on their trees; this fork has the breadth.

## 7. Artifacts generated

- `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F13-function-xref-map.md` — this file (final)
- `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F13-function-xref-map-STATUS.md` — progress tracker

In fork scratchpad (parent can consume):
- `master_edges.txt` — 762 edges `src dst` per line
- `edges_by_caller.txt` — 220 callers, callees sorted
- `indeg.tsv` — in-deg \t out-deg \t VA, 331 rows, desc by in-deg
- `dllmain_edges.txt`, `tls_edges.txt`, `cbinstall_edges.txt` — per-root edges
