---
scope: Posture — function inventory, call graph, top hubs, entropy, YARA pattern scan, syscall-stub scan, exports
binary: Potassium.dll (sha256 e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233)
merges: F06 syscall-stub-scan, F08 entropy-map, F12 procedure-inventory, F13 function-xref-map, F22 FUN_18001A840 hub, F102 top-20 hubs, F199 YARA patterns, F200 exports
---

# Function inventory + call graph + detection patterns

What Ghidra sees, what calls what, which functions dominate the readable surface, what the entropy map tells us, what YARA rules Potassium evades, why there are zero syscall stubs, why there are zero exports.

## 1. Procedure universe (F12)

### 1.1 Ghidra counts

| Measurement | Count | Source |
|---|---|---|
| Procedures recognised by Ghidra autoanalysis | **7,514** | REA `list_procedures` |
| RUNTIME_FUNCTION entries in `.pdata` | **11,147** | pefile |
| Coalesced procedures after chaining contiguous unwind ranges | **5,961** | pefile coalesce |
| Named by PDB / exports / debug | **0** | REA (all named `FUN_<va>`) |

Delta Ghidra 7,514 vs coalesced 5,961: Ghidra finds leaf functions MSVC emitted without unwind info + splits cold-block continuations. Nothing anomalous.

**All 7,514 procedures carry default `FUN_<va>` names.** Potassium ships without a PDB and without any exports, so Ghidra has zero name sources. Every readable function must be labelled by VA + a local alias.

### 1.2 Code span

- Lowest `BeginAddress` = `0x180001000`
- Highest `EndAddress` = `0x1803EAC41`
- Sum of `(end-begin)` = **3,869,880 B** of unwind-covered code
- Section span width = 4,103,233 B (span includes inter-fn padding)

### 1.3 Size histogram (raw RUNTIME_FUNCTION entries, F03 count)

| Size range | Count |
|---:|---:|
| [0, 32) | 2,392 |
| [32, 64) | 2,043 |
| [64, 128) | 2,183 |
| [128, 256) | 1,707 |
| [256, 512) | 1,338 |
| [512, 1024) | 813 |
| [1024, 2048) | 398 |
| [2048, 4096) | 187 |
| [4096, 8192) | 64 |
| [8192, 16384) | 14 |
| [16384, 65536) | 6 |
| [65536, +∞) | 2 |

### 1.4 Top-20 largest procedures (F12 coalesced)

| # | Begin VA | End VA | Size | Pieces |
|--:|---|---|---:|---:|
|  1 | `0x18001A840` | `0x180057442` | **248,834** | 1 |
|  2 | `0x180077B10` | `0x18008E367` | 92,247 | 1 |
|  3 | `0x18020B040` | `0x180219881` | 59,457 | 1 |
|  4 | `0x1801FF6E0` | `0x18020876A` | 37,002 | 1 |
|  5 | `0x1800700B0` | `0x180077B0A` | 31,322 | 1 |
|  6 | `0x1800019A0` | `0x18000853F` | 27,551 | 1 |
|  7 | `0x180106310` | `0x18010C03B` | 23,851 | 1 |
|  8 | `0x180163280` | `0x180168473` | 20,979 | 1 |
|  9 | `0x1802B8090` | `0x1802BC04D` | 16,317 | 1 |
| 10 | `0x1800EB130` | `0x1800EE73F` | 13,839 | 1 |
| 11 | `0x1802776A0` | `0x18027AA09` | 13,161 | 1 |
| 12 | `0x1800A4180` | `0x1800A6F4D` | 11,725 | 1 |
| 13 | `0x1801EBBC0` | `0x1801EE5D2` | 10,770 | 2 |
| 14 | `0x180008540` | `0x18000AE0E` | 10,446 | 2 |
| 15 | `0x18023E1D0` | `0x180240A7E` | 10,414 | 1 |
| 16 | `0x1802D8730` | `0x1802DAF7A` | 10,314 | 1 |
| 17 | `0x18013C6A0` | `0x18013EDAF` | 9,999 | 1 |
| 18 | `0x18005C940` | `0x18005EFDF` | 9,887 | 1 |
| 19 | `0x18021AAA0` | `0x18021D0EF` | 9,807 | 1 |
| 20 | `0x1801FD190` | `0x1801FF628` | 9,368 | 1 |

### 1.5 The 248,834-byte hub (F22)

`FUN_18001A840` — the single largest proc. **Classification: C++ virtual-method dispatcher.**

Byte-cited facts:
- Entry VA `0x18001A840`, end VA `0x180057441`, size **248,834 B**
- **3,496 basic blocks**, 3,747 Ghidra-recognised locals
- Stack frame = `0x1D308` = **119,560 B** (prologue `mov eax,0x1D308; call __chkstk`)
- `/GS` cookie frame (loads from `[rip+0x4C4469]` → `0x1804DECC0`)
- 13 resolved direct callees; 0 direct code xrefs TO entry
- `.pdata` xref at `0x1804FA7C8` (RUNTIME_FUNCTION unwind only)
- `.rdata` xref at **`0x1803EF480`** — a slot in an XOR-C4 vtable at `0x1803EF400`
- Unique 8-byte magic `0xAE6E9D12B9AB9B41` at `0x18001A8B7` (one hit in whole file)

Vtable at `0x1803EF400` holds ~22 virtual methods (decoded from `search_bytes("84 6c c5 44 c5 c4 c4 c4")` — XOR-C4 of `0x18001a840` LE qword — one hit at `0x1803EF480`). The 16 preceding slots are small sibling methods at `0x18001A200 .. 0x18001A7C0`; this hub is the "big" one; 5 more slots follow with small methods at `0x180057450` + `0x180059500..0x180059600` range.

Classic MSVC C++ RAII epilog at `0x180057400..0x180057441` — 3 destructor calls on local objects at `[rsp+0x18540]`, `[rsp+0x18118]`, `[.rdata+0x392FDE]`; cookie check; stack restore; pop; ret.

**What this is NOT** — exclusion list:

| Hypothesis | Rejected by |
|---|---|
| Luau opcode interp | Luau dispatchers are 85-256 handlers each <1KB; monolithic shape doesn't fit |
| State machine (TLS/FTP) | State machines have 10-30 cases × modest handlers |
| HTTP/JSON parser | nlohmann JSON uses inline recursive descent, not a 240 KB monolith |
| Enigma/VMP dispatcher body | 0 VM-dispatch bytes in binary (F06); standard MSVC epilog rules out dispatcher tail |
| Crypto primitive | No SIMD-heavy density; only one 8-byte unique magic at entry |
| CRT init / static ctor | DllMain chain walked clean by F70; zero reach into this proc |

**Best-fit interpretation**: master IPC / command dispatcher — likely an ixWebSocket `on_message` handler or a top-level `handle_command()` method that routes every incoming UI→runtime command through a monolithic switch. Each UNC case is inlined (3,496 BBs); each case has its own stack-local string/arg/result buffers (119 KB stack). The unique 8-byte magic is a session/protocol sentinel this handler validates near the top.

**Phase C implication**: NOT required for Potassium invisibility. This is Potassium's internal product logic (command dispatch), not its posture. Clone emits vtables through standard MSVC `virtual` declarations; MSVC packs them into `.rdata`; post-link XOR-C4 covers the entire `.rdata` block. No need to reproduce the 248 KB method.

## 2. Call graph (F13)

### 2.1 Reachable universe from 3 roots

| Root VA | Role | Nodes reached | Edges |
|---|---|---:|---:|
| `0x1803D7190` | DllMain (MSVC `_DllMainCRTStartup`) | 98 | 190 |
| `0x1803B3260` | TLS callback (log-sink wiring) | 183 | 476 |
| `0x180342380` | cb-install containing proc (writes `[rdi+0x6F8]`) | 66 | 99 |
| **Union (dedup)** | | **334** | **762** |

**Coverage ceiling: 334 / 7,514 ≈ 4.4%** of Ghidra's procedure universe is reachable from static entry points at rest. The other ~95.6% is reached only via:
- Indirect calls (CFG-dispatched vtables, computed JMP/CALL that Ghidra marks "unresolved")
- Code reached only after external loader XOR-C4 decrypts `.rdata` + `.CRT$XCU`
- CALL instructions emitted from runtime object methods via vtable

### 2.2 Zero-indegree roots in the static graph

| Root | Out-degree | Identity |
|---|---:|---|
| `0x1803D7190` | 2 | DllMain shell — `call 0x1803D74E0` then tail `jmp 0x1803D7050` |
| `0x1803B3260` | 6 | TLS callback body — called by Windows loader before DllMain |
| `0x180342380` | 10 | cb-install containing proc — holds `mov [rdi+0x6F8], rax` at offset +0x50 (`0x1803423D0`) |

The cb-install containing proc being a root with no inbound caller **confirms the P→gS producer is unresolved at rest**: whoever calls `0x180342380` with a valid `P=rdi` only exists in code reachable after external-loader decrypt or via vtable dispatch from runtime objects.

### 2.3 Top-20 in-degree hubs (F13 + F102)

| Rank | VA | F13-sub indeg | F102 global | Class | Identity |
|---:|---|---:|---:|---|---|
|  1 | `0x1803D6420` | 46 | **~700** | runtime | **`__security_check_cookie`** — `/GS` cookie epilogue. 700+ callers = `/GS` IS ON universally. |
|  2 | `0x1803D76B8` | 38 | ~470 | IAT thunk | `jmp qword ptr [0x1803EB958]` — top IAT import (likely `memcpy`) |
|  3 | `0x1803C58A0` | 28 | **142** | logging | LOG_FORMAT_DISPATCH base — vtable sink via `[*this+0x28]`, level gate `DAT_1804ED9C0` |
|  4 | `0x18036D3B0` | 43 | 127 | runtime | `memset(p, 0, n)` — zero-init helper |
|  5 | `0x1803C59B0` | 16 | 91 | logging | LOG_FORMAT tier-2 — args-forwarding thunk from `__VA_ARGS__` macro |
|  6 | `0x180365890` | 12 | 19 | crypto | **SSE XOR-decrypt helper** — 64 B unrolled SSE XORPS/MOVDQU, then 8 B, then byte tail. **Primary XOR-C4 lazy-string / IAT decryptor candidate.** |
|  7 | `0x180388B80` | 5 | 15 | crypto | **Constant-time memcmp** — MAC/hash equality, doesn't short-circuit |
|  8 | `0x1803C5030` | 12 | ~75 | logging | **Hexdump logger** — 16-bytes-per-row hex + printable-ASCII sidebar |
|  9 | `0x18036D9F0` | — | ~60 | runtime | **memcpy-with-decrypt helper** — reads XOR-C4 source, decrypts via hub 6, writes dest |
| 10 | `0x180092890` | 9 | 9 | C++ | `throw` thunk — `_CxxThrowException` stub |
| 11 | `0x180095540` | 13 | 13 | C++ | `operator new(size_t)` — size==0 → NULL; <0x1000 → `0x1803D6440`; ≥0x1000 → aligned-up allocator |
| 12 | `0x18036D3D0` | 13 | — | runtime | memset-and-tail-call-memcpy — `REP STOSB` then `JMP [0x1803EBB98]` |
| 13 | `0x180092930` | 13 | — | abort | `LEA RCX,[0x180435CD8]; CALL [0x1803EB3E8]; INT3` — abort/terminate |
| 14 | `0x1803D6EA0` | 13 | — | CRT | CRT atexit table walker (DllMain subtree) |
| 15 | `0x1803D76C4` | 21 | — | IAT thunk | `jmp qword ptr [0x1803EB948]` — 2nd top import |
| 16 | `0x1801307B0` | — | ~14 | resolver | **FNV-1a 32-bit API resolver** — seed `0x811C9DC5`, prime `0x01000193`; cross-ref `injection-peb/peb-walker-and-fnv-resolver.md` |
| 17 | `0x1801AB8C0` | — | — | hash | **xxHash32/xxHash64 body** — all 5 primes present |
| 18 | `0x180334500` | — | — | thread | Generic `spawn(fn, arg)` thunk → `_beginthreadex` |
| 19 | `0x180095A40` | — | — | C++ | `operator delete` — paired with #11 |
| 20 | `0x18011D9C0` | 5 | 1 | stub | **Vtable common-fallback** — 3-byte `b0 01 c3` (`mov al,1; ret`). NOT `_initterm` (F123 correction). |

### 2.4 Hub-family clusters

**A. Logging (ranks 3, 5, 8, triage from TLS root `0x1803B3260`) — 4 log entry points, all `/GS`-protected, all dispatching through `[RCX+0x28]` vtable with `[RCX+0x30]` as `this`.** Total 56+ log-call sites in the readable startup graph; probably 3-5× higher globally. The TLS CB builds the log-sink object early so every subsequent init can trace.

**B. Memory / CRT (ranks 2, 4, 9, 11, 12, 13, 15, 19) — 8 functions.** Standard C++ allocator surface + CRT staple. memcpy, memset, zero-init, operator new/delete, abort, throw. Standard MSVC toolchain match.

**C. Security (rank 1) — 1 function.** `__security_check_cookie` 700 global refs. `/GS` ON. Phase C must match.

**D. Crypto / hashing (ranks 6, 7, 16, 17) — 4 functions.** SSE XOR-decrypt helper + constant-time memcmp + FNV-1a resolver + xxHash. The decrypt-resolve-verify triad is the "active body" of Potassium's obfuscation runtime.

**E. Init + Luau hook (rank 10, 14, 18, 20 + TLS CB + cb-install) — 6 functions.** C++ throw, CRT atexit, thread spawn, vtable common-fallback, log-sink init, callback install.

### 2.5 IAT thunk layer

9 distinct IAT thunks observed in the F13 reachable graph, each `jmp qword ptr [IAT slot]` landing in a tight 60-byte region near `0x1803D76AC .. 0x1803D7700`:

| Thunk VA | IAT slot | F13-sub indeg |
|---|---|---:|
| `0x1803D76B8` | `[0x1803EB958]` | 38 |
| `0x1803D76C4` | `[0x1803EB948]` | 21 |
| `0x1803D76BE` | `[0x1803EB950]` | 8 |
| `0x1803D76AC` | `[0x1803EB968]` | 5 (`hasNoReturn=true` — throw destination) |
| `0x1803D76B2` | — | 3 |
| `0x1803D7700` | — | 2 |
| `0x1803D76FA` | — | 1 |
| `0x1803D768E` | — | 1 |
| `0x1803D76EE` | — | 1 |

Total thunk hits = 80 call-sites in the 762-edge readable graph ≈ **10.5% of all edges land on an IAT thunk**. Classic MSVC ILT-style import landing pad.

The actual IAT slots are XOR-C4'd on disk; which API each slot resolves to lives in `injection-peb/memory-and-handle-primitives.md` §IMPORT descriptor decode.

## 3. Entropy map (F08)

### 3.1 Whole-file

- 10,548,736 B total
- Split 50.3% payload / 49.7% zero-pad tail
- Payload entropy mean ~6.0; whole-file entropy 4.17 (dragged by zero tail)

### 3.2 Classification tally at 4 KiB granularity over 5.06 MB payload

| Class | Threshold | Runs | Blocks | Bytes | % payload |
|---|---|---:|---:|---|---:|
| packed | >7.5 | 2 | 3 | 12 KB | 0.23% |
| compressed-like | 7.0-7.5 | 8 | 24 | 96 KB | 1.85% |
| code | 5.5-7.0 | 54 | 979 | 3.92 MB | 75.52% |
| data | 4.0-5.5 | 52 | 238 | 952 KB | 17.93% |
| sparse | <4.0 | 19 | 52 | 208 KB | 4.02% |
| **payload total** | | 135 | 1,296 | 5.06 MB | 100% |
| zero_pad tail | 0.0 | — | 1,280 | 5.00 MB | — |

### 3.3 Per-section mean entropy

| Section | Raw range | Blocks | Mean | Dominant class |
|---|---|---:|---|---|
| PE_hdr | `0x000000..0x001000` | 1 | 5.40 | data |
| `.text` | `0x001000..0x3EB000` | 1,002 | ~6.1 | code |
| `.rdata` | `0x3EB000..0x4DD800` | 243 | mixed | data + packed islands |
| `.data` | `0x4DD800..0x4E9200` | 12 | 4.86 | data |
| `.pdata` | `0x4E9200..0x4FA000` | 16 | 5.65-5.69 | code-adjacent (table) |
| `.reloc` | `0x4FA000..0x4FFA00` | 6 | 5.63 | code-adjacent |
| zero_pad | `0x4FFA00..0xA0F000` | 1,280 | 0.0000 | all zero |

### 3.4 Packed / compressed-like hotspots (all in `.rdata`)

| Raw range | Mean E | Length | Nature |
|---|---|---|---|
| `0x415000..0x416000` | 7.791 | 4 KB | single-block packed outlier |
| `0x430000..0x432000` | 7.950 | 8 KB | highest sustained entropy in file |
| `0x3F9000..0x3FB000` | 7.076 | 8 KB | small compressed-like |
| `0x412000..0x413000` | 7.210 | 4 KB | |
| `0x418000..0x419000` | 7.246 | 4 KB | |
| `0x437000..0x438000` | 7.048 | 4 KB | |
| `0x454000..0x455000` | 7.009 | 4 KB | |
| `0x457000..0x458000` | 7.031 | 4 KB | |
| `0x467000..0x468000` | 7.463 | 4 KB | |
| **`0x46D000..0x47D000`** | **7.307** | **64 KB** | **single largest contiguous high-entropy block in whole file** |

The 64 KB block at `0x46D000..0x47D000` sits in `.rdata` after the XOR-C4 IMPORT descriptor table and before `.rdata` end. Likely the lazy-resolver's encrypted name/FNV hash table.

### 3.5 Big sparse regions (XOR-C4 covers near-zero plaintext)

| Range | Mean E | Nature |
|---|---|---|
| `0x438000..0x43E000` | 2.797 | 24 KB zeroed-pointer bss-like in `.rdata` |
| `0x441000..0x444000` | 2.850 | 12 KB similar |
| `0x48E000..0x49F000` | **2.350** | **68 KB — biggest sparse run; LoadConfig + Debug dirs XOR-C4'd preserving near-zero plaintext signature** |

**XOR with a constant preserves byte entropy.** This is a cover feature: a packed-vs-plaintext entropy test would never flag LoadConfig/Debug XOR-C4 encryption because the plaintext (mostly-zero structured records) stays mostly-zero after XOR 0xC4 (bytes mostly become `0xC4`, which is one dominant value = still low entropy).

### 3.6 `.text` entropy shelf

`.text` spans 4.1 MB. 1,002 × 4 KB blocks. **No block in `.text` exceeds entropy 6.956**; max observed in a code run is 6.560. The `.text` body does **NOT** read as packed at 4 KB granularity. This matches F06's finding of zero direct-syscall stubs — if `.text` were Enigma-virtualized, you'd see spiky high-entropy dispatchers. It isn't.

## 4. Syscall-stub scan (F06)

### 4.1 Conclusion

**Potassium.dll contains ZERO real x86-64 `syscall` instructions in `.text` at instruction boundaries.** Every `0F 05` byte pair in the image is operand bytes of another instruction, data in a jump table, or bytes inside `.rdata` (non-executable). YARA rules keyed on in-`.text` `syscall` opcodes will not fire.

### 4.2 Method

Scanned three byte patterns across `.text`, `.rdata`, and `.data`:
1. `0F 05` — raw syscall opcode
2. `4C 8B D1 B8` — Hell's Gate / sysenter stub prologue (`mov r10,rcx; mov eax,imm32`)
3. Same patterns in `.rdata` and `.data` for completeness

For each hit, read 16 B pre + 16 B post and manually disassembled.

### 4.3 `.text` hits — 8 total, ALL INCIDENTAL

| # | VA | Procedure | Classification |
|---|---|---|---|
| 1 | `0x180216FE9` | `FUN_18020B040` | rel32 operand of `JE rel32` (disp `0x0000050F`) |
| 2 | `0x180279189` | `FUN_1802776A0` | rel32 operand of `JBE rel32` (disp `0x0000050F`) |
| 3 | `0x1803210EB` | — (data) | byte-indexed switch/jump table |
| 4 | `0x180366AED` | `FUN_180366AB0` | misaligned across `JE short +0x0F` + `ADD EAX,imm32` opcode |
| 5 | `0x180368145` | `FUN_1803680D0` | rel32 operand of `JNE rel32` (disp `0x0000050F`) |
| 6 | `0x1803B3CCF` | `FUN_1803B35C0` | rel32 operand of `JE rel32` (disp `0x0000050F`) |
| 7 | `0x1803C13EF` | `FUN_1803C03E0` | `mov r9d, 0x50F` (4th-arg constant for a call) |
| 8 | `0x1803C9D4F` | `FUN_1803C9CC0` | same: `mov r9d, 0x50F` (call arg) |

Six of the eight are little-endian low-two-bytes of a 32-bit operand that happens to carry `0x0000050F`. One is a byte switch table. One is a byte boundary straddle. None decode as `syscall`.

### 4.4 `4C 8B D1 B8` hits in `.text` — 1 match, NOT a syscall stub

At `0x1801A38F8` inside `FUN_1801A38F0`:

```asm
44 8b 42 10      mov    r8d, [rdx+0x10]
4c 8d 4a 10      lea    r9,  [rdx+0x10]
4c 8b d1         mov    r10, rcx              ; ← pattern starts here (0x1801A38F8)
b8 01 00 00 00   mov    eax, 0x1              ; ← pattern extends through here
0f b6 49 05      movzx  ecx, byte [rcx+5]     ; ← NEXT OPCODE IS 0F B6 (movzx), NOT 0F 05
```

Coincidental Hell's-Gate prologue shape; next opcode is `0F B6` (`movzx`), not `0F 05` (`syscall`). No `syscall; ret` tail anywhere. Not a stub.

### 4.5 Hits in `.rdata` and `.data`

- `.rdata` `0F 05`: 3 hits, all in non-executable data (random-looking blobs; CPU cannot fetch as instructions)
- `.rdata` `4C 8B D1 B8`: 0 matches
- `.data` `0F 05`: 0 matches

### 4.6 Statistical context

- Expected `0F 05` hits in 10.5 MB by chance: `10,548,736 / 65,536 ≈ 161`
- Observed in `.text`: 8. Observed total: 11.
- **11 / 161 = 6.8% of chance rate.** Potassium's code generator **actively avoided** emitting `0F 05` byte pairs in non-syscall positions (via alternative register encodings, instruction scheduling, `/favor` tuning).

All kernel calls route through the Windows IAT (XOR-C4'd) + resolved by FNV-1a hash lookup at runtime. See `injection-peb/peb-walker-and-fnv-resolver.md`.

## 5. Export directory (F200)

### 5.1 Scope correction

F200 as spec'd asked to read 8 B at `0x1800001A0` (DataDirectory[0] EXPORT). F200 instead read 8 B at `0x1800001A8` (DataDirectory[1] IMPORT, off-by-8). The IMPORT descriptor dump it produced is valuable byte-level evidence for the import structure (reused in `injection-peb/memory-and-handle-primitives.md`), but it did not technically verify the EXPORT claim.

### 5.2 EXPORT directory (from F05 posture ground-truth)

F05 confirmed `DataDirectory[0] EXPORT`:
- VA = `0x00000000`
- Size = `0x00000000`
- **EMPTY — 0 exports.**

### 5.3 IMPORT descriptor dump (from F200's off-by-8 read)

DataDirectory[1] IMPORT = VA `0x004D982C`, Size `0x21C` (540 B).

Raw 40 B at `0x18049982C`:

```
54 a5 8d c4  c4 c4 c4 c4  c4 c4 c4 c4  c4 49 8d c4
a4 b3 8d c4  6c 98 8d c4  84 a2 8d c4  ec 9d 8d c4
c4 c4 c4 c4  c4 c4 c4 c4
```

After per-byte XOR `0xC4`:

```
90 61 49 00  00 00 00 00  00 00 00 00  00 8D 49 00
60 77 49 00  A8 5C 49 00  40 66 49 00  28 59 49 00
00 00 00 00  00 00 00 00
```

Interprets as IMAGE_IMPORT_DESCRIPTOR array (20 B per record):
- #1: OriginalFirstThunk `0x00496190`, TimeDateStamp `0`, Fwd `0`, Name RVA `0x00498D00`, FirstThunk `0x00497760`
- #2: OriginalFirstThunk `0x00495CA8`, TimeDateStamp `0x00496640` (unusual non-zero — see `injection-peb/` subject docs for full 26-descriptor decode)

**Full IMPORT descriptor → DLL name decode lives in `injection-peb/memory-and-handle-primitives.md`.** This posture doc tracks only (a) EXPORT dir empty, (b) IMPORT dir XOR-C4'd and non-empty.

## 6. YARA pattern scan (F199)

### 6.1 Methodology

4 encodings tested per pattern: plain, XOR-0xC4, UTF-16LE, UTF-16LE+XOR-0xC4. 180+ patterns across 7 families.

### 6.2 What a Hyperion YARA scan would key on (hypothesis)

| Family | Why it's a signal |
|---|---|
| A. `lua_*` / `luaL_*` / `luau_*` identifiers | Executors embed Luau compiler; names leak as strings |
| B. sUNC vocabulary (`hookfunction`, `getrawmetatable`, `HttpGet`, `loadstring`, ...) | Published UNC spec; non-host `hookfunction` string = 100% executor |
| C. Luau VM struct names (`global_State`, `TValue`, `LUA_T*`, `LUA_ERR*`) | Appear in Luau debug/error; a 3rd-party DLL with them = suspicious |
| D. OP_* opcode strings + bytecode version bytes | Disassembler emitters |
| E. Syscall stubs — `0F 05`, `4C 8B D1 B8 ?? ?? ?? ?? 0F 05 C3` (Hells Gate) | Direct-syscall footprint |
| F. PEB walks + FNV hashing | `gs:[0x60]` + `0x811C9DC5`/`0x01000193` = lazy API resolver |
| G. Roblox/Byfron/Hyperion/executor name strings | Trivially named enemies |
| H. Inline hook / RWX / scanner markers | Detour / IAT thunk shapes |

### 6.3 What Potassium carries (PRESENT set)

| Family | Pattern | Hits (all 4 encodings) | Explanation |
|---|---|---|---|
| B (false +) | `WebSocket` | 2 plain + 4 XOR-C4 | ixws RFC 6455 header tokens (`Sec-WebSocket-Key`, `Sec-WebSocket-Accept`, ...) — not sUNC |
| C (false +) | `Proto` | 1 plain + 7 XOR-C4 + 1 UTF-16-XOR-C4 | Protobuf/prototype/HTTP `Proto1-1` substrings — not Luau `Proto*` |
| C (false +) | `Table` | 1 XOR-C4 | `TableWith`/`ImGuiTable*`/`HashTable` — not Luau `Table*` |
| D (false +) | `OP_NOT` | 1 XOR-C4 | 6-byte substring collision — no corresponding OP_ADD/SUB/CALL/RETURN |
| E (noise) | `0F 05` | 11 total (actively suppressed) | 8 in `.text` all incidental (F06); 3 in `.rdata` non-executable |
| E (noise) | `4C 8B D1 B8` | 1 | coincidental Hell's-Gate prologue; next op is `0F B6`, not `0F 05` |
| F (present) | `gs:[0x60]` | 36 | **36 PEB-walk sites** — cross-ref `injection-peb/peb-walker-and-fnv-resolver.md` |
| F (present) | FNV seed `0x811C9DC5` | 5 | FNV-1a resolver sites |
| F (present) | FNV prime `0x01000193` | 53 | multiplier reused every hash-step |
| H (noise) | `FF 25` | 200 | standard IAT indirect jumps |
| H (noise) | `48 B8 ?? ... FF E0` | 200 | LTCG-shape coincidence; not hook pattern at this density |

### 6.4 What Potassium strips (ABSENT set — ALL 0 hits across 4 encodings)

**64 Luau C-API identifiers** — `lua_State`, `lua_pcall`, `luau_load`, `LUAU_VERSION`, all `luaL_*`, all `luaopen_*`, all push/pop/read/table/field APIs, all error/coroutine APIs. Despite F160 confirming 78 Luau AST classes compiled in + F34 confirming 54 lua_CFunction bodies, Potassium's dispatch is FNV-1a hashed and compiler symbols are mangled past recognition by LTCG + /OPT:REF/ICF.

**57 of 58 sUNC/executor vocabulary** — `hookfunction`, `hookmetamethod`, `newcclosure`, `getgenv`/`getrenv`/`getsenv`/`getreg`/`getgc`, `checkcaller`, `getnamecallmethod`/`setnamecallmethod`, `getcallingscript`/`getscripts`/`getloadedmodules`, `getrawmetatable`/`setrawmetatable`/`setreadonly`/`isreadonly`, `loadstring`, `cloneref`/`compareinstances`, `iscclosure`/`islclosure`/`clonefunction`, `getupvalues`/`getupvalue`/`setupvalue`/`getconstants`/`getconstant`/`setconstant`/`getprotos`/`getproto`, `isexecutorclosure`/`identifyexecutor`/`getfpscap`/`setfpscap`, `queue_on_teleport`, `HttpGet`/`HttpPost`, `readfile`/`writefile`/`appendfile`/`listfiles`/`makefolder`/`delfolder`/`delfile`, `firetouchinterest`/`fireproximityprompt`/`fireclickdetector`/`fireclickdetectorex`, `mousemoverel`/`mousemoveabs`/`mouse1click`/`mouse2click`/`iskeydown`/`isrbxactive`, `setclipboard`/`getclipboard`, `messagebox`, `rconsoleprint`/`rconsoleinput`/`rconsoleclear`, `debug.getupvalues`/`debug.setupvalue`/`debug.getconstants`. (The only sUNC near-match is `WebSocket` — explained in §6.3 as ixws RFC token.)

**23 Roblox/Byfron/Hyperion/Potassium/Executor names** — `Roblox`, `ROBLOX`, `RobloxPlayerBeta`, `RobloxStudio`, `Byfron`, `Hyperion`, `HyperionProtection`, `Potassium`, `POTASSIUM`, `Synapse`, `ScriptWare`, `Fluxus`, `Oxygen`, `KrnlBetaUI`, `Executor`, `executor`, `EXECUTOR`, `ScriptContext`, `DataModel`, `Workspace`, `Players`, `Game.Workspace`, `game.Workspace`. **Zero plain, zero XOR-C4, zero UTF-16.** No self-name, no enemy-name, no competitor-name.

**67 of 68 OP_* Luau opcode names** — only `OP_NOT` collides as substring.

**All syscall stub shapes** — `0F 05 C3` syscall+ret, Hells Gate `4C 8B D1 B8 imm 0F 05`: 0 and 1 respectively, both below noise floor.

### 6.5 Statistical context on bytecode version noise

Luau bytecode version bytes (versions 1..6 × typesversion), each tested as 2-byte pattern: 139-200 hits per pattern. Expected by chance in 10.5 MB: 161. All within sampling variance. **No scan-usable signal.**

### 6.6 Inferred Hyperion YARA rule content

From what Potassium strips (must avoid) vs carries (can afford):

**Hyperion YARA almost certainly keys on:**
1. Luau C-API symbol strings in non-RobloxPlayerBeta modules
2. sUNC vocabulary strings (`hookfunction`, `getrawmetatable`, `HttpGet`, `loadstring`, `setclipboard`, `queue_on_teleport`)
3. Self-name strings (`Executor`, competitor names)
4. Luau VM struct string leakage (`global_State`, `LUA_TSTRING`)
5. Direct syscall stub patterns (`0F 05 C3`, Hells Gate)

**Hyperion YARA likely does NOT key on (at least not alone):**
- Generic PEB walk (`gs:[0x60]`) — Windows modules do this
- FNV-1a constants — too many libraries use FNV
- `WebSocket` string — every networked app has it
- `FF 25` indirect thunks — standard IAT
- `0F 05` in isolation — compilers legitimately emit this via intrinsics

(Because Potassium carries these and is invisible.)

## 7. Phase C clone recipe for YARA invisibility

Required to match Potassium's YARA invisibility per F199 analysis:

1. **Strip every Luau C-API symbol string from `.rdata`.** `/OPT:REF` + no debug symbols is not enough — Luau sources plant some as string literals unless each site is migrated to hashed dispatch.
2. **Strip every sUNC vocabulary string.** Dispatch UNC by FNV-1a hash (hub `0x1801307B0` pattern — seed `0x811C9DC5`, prime `0x01000193`).
3. **Strip every Roblox/Byfron/Hyperion/executor identifier.** No `"CorvusExec"` in `.rdata`. No `"Hyperion"` even in a comment/debug-print. No `"RobloxPlayerBeta"` — resolve the host base via PEB-walk match on FNV(`"ROBLOXPLAYERBETA.EXE"`) hash constant, not the string.
4. **Strip every `LUA_T*` / `LUA_ERR*` constant name.** Numerical tags only, no error-message strings including them.
5. **Zero direct-syscall stubs.** No `0F 05` in `.text`. Route every ntdll call through XOR-C4'd IAT + FNV-1a resolver.
6. **XOR-C4 the full `.rdata` directory at post-link** including IMPORT descriptors + TLS + LoadConfig + Debug + UNWIND_INFO bodies in `.pdata` + `.CRT$XCU`.
7. **Keep FNV-1a + PEB walk pattern as-is** — Potassium carries them openly and passes.
8. **`WebSocket` / libcurl / mbedTLS string footprint is fine** at Potassium's density — don't waste effort scrubbing ixws protocol strings.

## 8. Posture ground-truth (function + detection)

| Claim | Value | Source |
|---|---|---|
| Ghidra procs | 7,514 | F12 |
| RUNTIME_FUNCTIONs | 11,147 | F03 |
| Coalesced procs | 5,961 | F03 |
| PDB/export names | 0 | F12 / F200 |
| Largest proc size | 248,834 B (`FUN_18001A840`) | F12 / F22 |
| Static-reachable procs from DllMain+TLS+cb-install | 334 (4.4%) | F13 |
| `__security_check_cookie` global callers | ~700 | F102 |
| LOG_FORMAT hub | `0x1803C58A0` (142 callers) | F102 |
| SSE XOR-decrypt | `0x180365890` (19 callers) | F102 |
| Constant-time memcmp | `0x180388B80` (15 callers) | F102 |
| FNV-1a resolver | `0x1801307B0` (~14 callers) | F102 |
| xxHash body | `0x1801AB8C0` | F102 |
| IAT thunk cluster | 9 thunks in 60-byte region near `0x1803D76AC..0x1803D7700` (~10.5% of all readable edges) | F13 |
| Vtable common-fallback | `0x18011D9C0` = `b0 01 c3` (`mov al,1; ret`) | F102 |
| `.text` max 4KB-window entropy | 6.56 | F08 |
| `.text` packed blocks | 0 | F08 |
| `.rdata` packed hotspot | `0x430000..0x432000` E=7.95 | F08 |
| `.rdata` largest contiguous high-E block | `0x46D000..0x47D000` 64 KB E=7.30 | F08 |
| `0F 05` syscall opcodes in `.text` | 8 (all incidental, 6.8% of chance rate) | F06 |
| `0F 05 C3` syscall+ret | 0 | F06 / F199 |
| Hells Gate full shape | 1 (noise) | F199 |
| EXPORT dir | empty (0 exports) | F05 / F200 |
| IMPORT dir | XOR-C4'd, 26 DLLs, 510 IAT slots | F200 / F05 |
| Luau C-API strings | 0 hits (64 patterns × 4 encodings) | F199 |
| sUNC vocabulary strings | 0 hits (57 of 58 absent; `WebSocket` is ixws) | F199 |
| Roblox/Byfron/Hyperion/executor names | 0 hits | F199 |
| OP_* opcode names | 0 hits (except `OP_NOT` substring collision) | F199 |
| PEB walk `gs:[0x60]` | 36 sites | F199 |
| FNV seed `0x811C9DC5` | 5 sites | F199 |
| FNV prime `0x01000193` | 53 uses | F199 |

## 9. Source files (archived in `_sources/`)

- F06 syscall-stub-scan (8.5 KB)
- F08 entropy-map (27.5 KB)
- F12 readable-procedure-inventory (8.9 KB)
- F13 function-xref-map (21.5 KB)
- F22 FUN_18001A840-hub (12.5 KB)
- F102 top20-hubs (8.8 KB)
- F199 yara-patterns (19.9 KB)
- F200 exports (6.7 KB)
