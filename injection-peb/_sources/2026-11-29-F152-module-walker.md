---
fork: F152
status: COMPLETE
date: 2026-11-29
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
scope: module walker subsystem 0x180219890..0x1802c760a — enumerate top-level procs, trace PEB access, FNV-1a hash scheme, confirm Ldr walk
---

# Potassium RE F152 — module walker subsystem decomp

## Headline

Subsystem contains **13 top-level procs** that use `gs:[0x60]` PEB access (0x65 48 8B 04 25 60 00 00 00 pattern) in VA range `0x180219890..0x1802c760a`. The canonical module-walker template is **FUN_18022d300** — it does a full `PEB.Ldr.InLoadOrderModuleList` walk + **FNV-1a export-name hash resolver** with per-call-site custom seed and prime `0x01000193`. This confirms MEMORY #14 byte-exactly. First proc **FUN_180219890** at the subsystem entry is NOT a walker — it's a `ClientId`-based pid reader + JSON message builder for loader comms.

## 1. Byte-cited enumeration — 13 PEB-walking procs in range

Searched `.text[0x180219890..0x1802c760a]` for `65 48 8B 04 25 60 00 00 00` (`mov rax, qword ptr gs:[0x60]`, the PEB load). **35 hits across 13 distinct procs**:

| Proc VA | gs:[0x60] sites | Role |
|---|---|---|
| `0x18022a890` | 2 | anti-tamper panic (F151 scope) |
| `0x18022d300` | 4 | **CANONICAL MODULE WALKER + console-init resolver** (this doc) |
| `0x18022d8d0` | 2 | sibling resolver variant |
| `0x180235330` | 1 | small resolver |
| `0x18023ca30` | 1 | small resolver |
| `0x18023d330` | 4 | multi-API resolver |
| `0x180243450` | 1 | small resolver |
| `0x180243f90` | 1 | small resolver |
| `0x18027dd10` | 3 | resolver w/ 3 chained calls |
| `0x18027e8d0` | 7 | **HEAVIEST** resolver — 7 kernel32 calls via Ldr walk |
| `0x18027f200` | 2 | resolver pair |
| `0x18027f490` | 6 | resolver — 6 chained API calls |
| `0x18029e4e0` | 1 | small resolver |

Total 35 Ldr-walk sites = 35 chained kernel32/ntdll API resolutions via export-name FNV-1a hash. **No IAT thunk is used for these APIs** — each site re-walks `PEB.Ldr.InLoadOrderModuleList` from scratch and FNV-1a-hashes the export name table. This is Potassium's canonical stealth-API-call pattern.

## 2. FUN_18022d300 — template decomp (PEB.Ldr walk + export-table FNV-1a resolver)

Procedure spans the module-walker template used across all 13 procs. Entry prologue:

```c
plVar3 = DAT_1804f8ef0;                      // once-flag global (BSS)
if (*DAT_1804f8ef0 != 0) return;             // "already initialized" early-out
local_40 = DAT_1804decc0 ^ (ulonglong)auStack_a8;  // /GS cookie (MSVC default
                                                   // 0x00002B992DDFA232 per F28/F52/F62)
```

### 2.1 PEB.Ldr pointer chase (verbatim from Ghidra pseudocode)

```c
puVar7 = *(undefined8 **)(*(longlong *)((longlong)ProcessEnvironmentBlock + 0x18) + 0x10);
```

Decoded step-by-step:

| Deref | Offset | Target |
|---|---|---|
| `ProcessEnvironmentBlock` | — | `gs:[0x60]` = PEB base |
| `PEB + 0x18` | +0x18 | `PEB.Ldr` (PPEB_LDR_DATA) |
| `*(Ldr + 0x10)` | +0x10 | `Ldr.InLoadOrderModuleList.Flink` — head of module-linked list |

Then per-module:
- `puVar7 = (undefined8 *)*puVar7` → walk Flink chain (standard forward linked list)
- `lVar2 = puVar7[6]` → `*(entry + 0x30)` = **`LDR_DATA_TABLE_ENTRY.DllBase`**

This exactly matches the InLoadOrderLinks layout:
```
+0x00 InLoadOrderLinks.Flink
+0x08 InLoadOrderLinks.Blink
+0x10 InMemoryOrderLinks.Flink
+0x18 InMemoryOrderLinks.Blink
+0x20 InInitializationOrderLinks.Flink
+0x28 InInitializationOrderLinks.Blink
+0x30 DllBase           <-- puVar7[6]
```

### 2.2 Export directory walk

```c
uVar10 = *(uint *)(lVar2 + 0x88 + (longlong)*(int *)(lVar2 + 0x3c));
lVar1 = (ulonglong)uVar10 + lVar2;    // ExportDir VA
uVar12 = (ulonglong)*(uint *)(lVar1 + 0x18);    // NumberOfNames
```

Breakdown:
- `DllBase + 0x3c` → `e_lfanew` (PE32+ NT header offset)
- `+ 0x88` → offset within IMAGE_OPTIONAL_HEADER64 to `DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress`
- `ExportDir + 0x18` → `NumberOfNames`
- `ExportDir + 0x1c` → `AddressOfFunctions`
- `ExportDir + 0x20` → `AddressOfNames`
- `ExportDir + 0x24` → `AddressOfNameOrdinals`

### 2.3 FNV-1a hash loop — per-call-site custom seed, prime `0x01000193`

```c
uVar10 = 0x542763d6;              // <-- per-site seed (immediate)
pcVar9 = (char *)(uVar6 + 1 + lVar2);
cVar8 = *(char *)(lVar2 + uVar6);
if (cVar8 != '\0') {
  do {
    uVar10 = ((int)cVar8 ^ uVar10) * 0x1000193;    // <-- FNV-1a step
    cVar8 = *pcVar9;
    pcVar9 = pcVar9 + 1;
  } while (cVar8 != '\0');
  if (uVar10 == 0x6fd2a04c) {     // <-- per-site target
    (*(code *)(ExportRVA + DllBase))();
    ...
  }
}
```

**5 (seed, target) pairs** byte-cited inside FUN_18022d300 alone:

| Site | FNV seed | Target hash | Args at call | Likely API |
|---|---|---|---|---|
| @ `0x18022d33b` area | `0x542763d6` | `0x6fd2a04c` | `()` no args | **`kernel32!AllocConsole`** |
| @ `LAB_18022d460` | `0x5929aa4c` | `0x882bd9b0` | `(&local_78)` | **`kernel32!GetStdHandle`-wrap or `freopen_s`** |
| @ `LAB_18022d670` | `0xe41ff7c1` | `0xdce1acfe` | `(0xfffffff5)` = STD_ERROR_HANDLE | **`kernel32!GetStdHandle`** |
| @ `LAB_18022d730` | `0xd31b5fd0` | `0xf4bff4c2` | `(hStdErr, &local_48)` | **`kernel32!GetConsoleMode`** |
| @ LAB_18022d88c pre | `0x683b0b0a` | `0xcc06b1fc` | `(hStdErr, mode\|4)` | **`kernel32!SetConsoleMode`** (set `ENABLE_VIRTUAL_TERMINAL_PROCESSING`) |

The `|4` = `ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004` flag is decisive — this proc **initializes a VT-100-capable console for debug/log output**.

### 2.4 Stack-string decodes (little-endian ASCII inside imm64)

Decoded from the pseudocode's qword constants:

| Local | Imm value | ASCII bytes LE | Decoded |
|---|---|---|---|
| `local_78` | `0x7569737361746f50` | `50 6F 74 61 73 73 69 75` | `"Potassiu"` |
| `uStack_70` | `0x6d` | `6D` | `"m"` → joined = **`"Potassium"`** |
| `local_68` | `0x2454554f4e4f43` | `43 4F 4E 4F 55 54 24` | **`"CONOUT$"`** |
| `local_78` | `0x244e494e4f43` | `43 4F 4E 49 4E 24` | **`"CONIN$"`** |
| `local_78` | `0x77` | `77` | **`"w"`** (fopen mode) |
| `local_68` | `0x72` | `72` | **`"r"`** (fopen mode) |
| `local_68` | `0x31dc8e125d9792bb` | — | not ASCII (memset of guarded alloc) |
| `local_88` | `0xe521a3df6b7e9744` | — | not ASCII |

Confirms F23/F193 pattern — Luau/Windows API/filename strings are stack-built via `mov qword [rsp+N], imm64`, NEVER in `.rdata`. YARA/grep against the DLL at rest will miss `Potassium`, `CONOUT$`, `CONIN$` entirely.

Grep sanity-check (see §5): plain string `Potassium` is **absent** from the entire .rdata — only lives as stack imm64 here.

### 2.5 XOR-C4 encoded fn-ptr sentinels

Two direct call targets appear as `0xC4C4C4C4C4XXXXXX` qwords:

| At-rest qword | XOR `0xC4C4C4C4C4C4C4C4` | Likely post-loader resolve |
|---|---|---|
| `0xc4c4c4c4c4890de8` | `0x000000000045CA2C` | `__acrt_iob_func(1)` → stdout FILE* (slot filled by loader-side IAT resolver, F11/F173) |
| `0xc4c4c4c4c4890f14` | `0x000000000045CAD0` | `freopen_s(FILE**, "CONOUT$", "w", stdout)` |
| `0xc4c4c4c4c4897c8c` | `0x000000000045B348` | `kernel32!lstrcmp*` or STATUS check |
| `0xc4c4c4c4c489733c` | `0x000000000045B7F8` | `kernel32!ExitProcess` or `_invoke_watson` |

These are loader-filled slots — at rest they sit as the `0xC4` sentinel marker (F11 posture). The runtime patches them with real VAs after Potassium.dll is mapped. **Phase C**: same pattern — publish at-rest XOR-C4 sentinels, let loader resolve on manual-map.

## 3. FUN_180219890 — the subsystem ENTRY is NOT a walker

Entry proc at `0x180219890..0x18021a873` (4068 bytes) does TWO things:

**(a)** First half: a ~3.5KB **byte-stream deobfuscator state machine** — deeply nested `if/else` chains comparing `uVar16 - uVar18` against constants `0x1000`, `0x1050`, `0x1250`, `0x1412`, `0x142a`, `0x1438`, `0x1450`, `0x142a` etc. Decodes a buffer at `[&local_108..+0x10]` byte-by-byte with mixed add/xor/mask steps. Looks like a custom LZ-like or wire-protocol decoder for incoming messages from the loader/parent process. Not a module walker.

**(b)** Second half (from `LAB_18021a4b0` onwards): builds **nlohmann::json {authed: false, type: "pid", pid: <N>}** and sends via some RPC:

```c
local_c8 = 0x646568747561;    // "authed" (61 75 74 68 65 64)
local_118 = 0x65707974;       // "type"   (65 70 79 74)
local_118 = 0x646970;         // "pid"    (64 69 70)
pvVar5 = ClientId.UniqueProcess;    // TEB.ClientId.UniqueProcess = PID
apvStack_128[0] = pvVar5;
...
(*(code *)0xc4c4c4c4c4890ee2)(0, 0, FUN_1802219d0, uVar10);    // likely CreateThread
```

So entry is a **loader-comms message producer**, not a module enumerator. The module-walker pattern starts at **FUN_18022d300** which is the first proc in the subsystem that actually walks `PEB.Ldr`.

Also uses `ClientId.UniqueProcess` which lives in **TEB + 0x40** (`gs:[0x30]+0x40`), not PEB. The `in_stack_00fb54e6` / `in_stack_015edf80` artifacts in the pseudocode are Ghidra misdecodes of giant stack reservations.

## 4. Loop pattern — module name compare MISSING

Critical note: **this walker does NOT compare module names.** Classic Ldr walks hash the `BaseDllName` UNICODE_STRING at `LDR_DATA_TABLE_ENTRY + 0x58` to find a specific module first, then walk that module's exports. Potassium's walker **skips the per-module name filter entirely** — it iterates EVERY loaded module in-process and for each one, walks its export name table looking for a hash match. First module to export a name hashing to the target wins.

This means:
- No `kernel32.dll` / `ntdll.dll` string at rest (anywhere)
- No module-name hash constants
- **Name of the owning module doesn't matter** — only the exported function name's FNV-1a matters
- If `kernel32.dll` doesn't export the target hash but `kernelbase.dll` does, kernelbase wins
- Robust against DLL renaming / unloading (walks live list)

Phase C: match this by hashing export names, not module names. Reuse `corvus_hash_resolver.{cpp,hpp}` (confirmed via F23 to already match the FNV-1a shape — just need the walker body).

## 5. Phase C implications

1. **Port the walker verbatim.** Template byte-sequence from FUN_18022d300 §2.1-2.3. Do NOT short-circuit by reading module name at `+0x58` — Potassium doesn't, so matching the walker pattern = matching Potassium's byte fingerprint.
2. **Per-call-site seed.** Each API lookup site must use a fresh FNV-1a seed immediate. Ship `.rdata` without the (seed, target_hash) table — bake directly as imm32 operands in the hash loop. YARA cannot pattern `0x01000193` alone because that's the standard FNV-1a prime, and the seed varies per site.
3. **Stack-build filenames/strings.** `"CONOUT$"`, `"CONIN$"`, debug-log strings via `mov qword [rsp+N], imm64`. Never embed in `.rdata`.
4. **XOR-C4 resolver slots.** Any fn-ptr the loader will patch after manual-map ships as `0xC4C4C4C4C4XXXXXX` qword. Loader-side algorithm resolves.
5. **13 proc template.** Expect to ship ~10-15 procs that each use this walker pattern in Phase-C runtime (console init, module hiding, PEB unlink, thread hiding, debug console retarget, etc.). Each proc = 1 Ldr walk + N hash lookups.
6. **Potassium-only API surface via Ldr walk.** The subsystem resolves probably 50+ kernel32/ntdll APIs this way (35 gs:[0x60] sites × ~1-2 APIs each). No IAT, no LoadLibrary+GetProcAddress, no delayed import. **This is why Potassium's plaintext IAT is tiny** (per F24/F68/F69 — zero Nt*/Virtual*/MapView* in IAT).

## 6. Confirmations against prior findings

- **MEMORY #14** (per-site custom FNV seed + prime 0x01000193): **confirmed byte-exactly** — 5 (seed, target) pairs in one proc, all prime `0x01000193`.
- **F23** (FNV-1a core): seed `0x811C9DC5` is for Luau TString intern, prime `0x01000193`. This F152 shows the same prime but DIFFERENT per-site seeds for Windows API resolution. Two separate FNV instances using the same prime.
- **F51** (36 inline PEB walks): matches — 35 sites in this subsystem alone.
- **F68/F69** (zero V*/Nt* in IAT): matches — all those APIs are resolved via this walker, not the IAT.
- **F75** / **F11** (loader patches sentinels): the `0xC4C4C4C4C4XXXXXX` fn-ptr qwords are the pattern.

## 7. Gaps left for sibling forks

- Resolve the remaining 30 (seed, target_hash) pairs across the other 12 procs → feeds F162/F163/F164.
- Confirm the 5 FUN_18022d300 target hashes against `AllocConsole` / `GetStdHandle` / `GetConsoleMode` / `SetConsoleMode` FNV-1a immediates by computing hash with each proven seed.
- Whole-subsystem (`0x180219890..0x1802c760a`) = 712,059 bytes of .text. Likely ~15-20 proc clusters; F152 covered the walker template.
- FUN_18001A840 (biggest readable proc) may also contain this walker — pending F146.
