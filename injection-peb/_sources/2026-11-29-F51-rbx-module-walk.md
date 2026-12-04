---
date: 2026-11-29
fork: F51
scope: PEB walk / LDR_DATA_TABLE_ENTRY traversal / hashed API resolver primitive
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
dmca: 17 USC 1201(f) interop on owner-licensed binary
---

# F51 — Potassium module walk / hashed-API resolver primitive

## TL;DR

Potassium does **NOT** use `GetModuleHandleA` via the IAT despite F19 reporting 3273 `FF 25 [GetModuleHandleA_IAT]` thunks. Those thunks are **compiler-emitted import stubs the actual code paths never hit at runtime**. Real module resolution is a **hand-rolled PEB walk + FNV-1a-32 export-by-hash resolver** inlined into every call site.

- **36 identical PEB-walk heads** at `gs:[0x60] -> PEB+0x18 -> LDR_DATA+0x10 -> loop(Flink -> DllBase@+0x30)`
- **Per-call-site custom seed** (one seed per primitive call) — defeats signature grep on the standard FNV-1a offset basis `0x811C9DC5`
- **Standard FNV-1a prime `0x01000193`** retained, so the loop is byte-signatureable but only by prime, not seed
- **Two hashes resolved this fork** (`MessageBoxA` + `ExitProcess`) — Potassium's panic path
- 14 distinct procedures contain the pattern; hottest is `FUN_18027e8d0` (7 hits), then `FUN_18027f490` (6 hits)
- Phase C clone: emit this primitive verbatim as the ONLY module-resolution path, keep the compiler-emitted `FF 25` IAT thunks as decoys

Byte-cite fidelity: every byte quoted here was read this session via `mcp__rea__read_bytes` or `mcp__rea__search_bytes` on the binary whose sha256 is in the header. Evidence IDs: `ev_9e9da5afc1b294c6…` (search hits), `ev_647e81e677f4b122…` (read @ 0x18022b681), `ev_34f66a6f6d289e98…` (pseudo-code FUN_18022a890).

## 1. The primitive — 96-byte prologue at 0x18022b681

Raw bytes read this session (`length=96`):

```
65 48 8B 04 25 60 00 00 00                   mov rax, gs:[0x60]              ; TEB -> PEB
48 8B 40 18                                  mov rax, [rax+0x18]             ; PEB.Ldr -> PEB_LDR_DATA
48 8B 40 10                                  mov rax, [rax+0x10]             ; PEB_LDR_DATA.InLoadOrderModuleList.Flink
0F 1F 40 00                                  nop dword ptr [rax]
66 66 0F 1F 84 00 00 00 00 00                nop word ptr [rax+rax]
4C 8B 58 30                                  mov r11, [rax+0x30]             ; LDR_DATA_TABLE_ENTRY.DllBase
49 63 4B 3C                                  movsxd rcx, dword ptr [r11+0x3C]; e_lfanew (PE header RVA)
41 8B 94 0B 88 00 00 00                      mov edx, [r11+rcx+0x88]         ; DataDirectory[0].VirtualAddress (Export dir RVA)
4A 8D 34 1A                                  lea rsi, [rdx+r11]              ; Export Directory VA
85 D2                                        test edx, edx
74 5F                                        jz +0x5F                        ; no exports -> skip to Flink step
44 8B 56 18                                  mov r10d, [rsi+0x18]            ; IMAGE_EXPORT_DIRECTORY.NumberOfNames
45 85 D2                                     test r10d, r10d
74 56                                        jz +0x56
8B 7E 20                                     mov edi, [rsi+0x20]             ; AddressOfNames RVA
49 03 FB                                     add rdi, r11                    ; AddressOfNames VA
66 0F 1F 84 00 00 00 00 00                   nop word ptr [rax+rax]
41 FF CA                                     dec r10d                        ; loop: iterate names top-down
42 8B 0C 97                                  mov ecx, [rdi+r10*4]            ; name RVA[i]
41 B9 A9 23 84 15                            mov r9d, 0x158423A9             ; FNV-1a-32 CUSTOM SEED (anti-signature)
4C 8D 41 01                                  lea r8, [rcx+1]                 ; start of hash loop (after first byte)
```

Observation: offset `0x30` from the list entry is `LDR_DATA_TABLE_ENTRY.DllBase` on Win10/Win11 x64, confirmed. The list-entry pointer `[rax+0x10]` from `PEB_LDR_DATA` is the `InLoadOrderModuleList.Flink` field. The linked list traversal uses `puVar7 = (undefined8 *)*puVar7;` (Ghidra decomp) = `mov rsi, [rsi]` — first qword of LDR_DATA_TABLE_ENTRY is `InLoadOrderLinks.Flink`.

## 2. Hash loop

From `mcp__rea__procedure_pseudo_code FUN_18022a890` (Ghidra output):

```c
uVar14 = 0x158423a9;                     // custom seed, NOT standard FNV offset basis
pcVar13 = (char *)(name_va + 1);
cVar5 = *(char *)name_va;
if (cVar5 != '\0') {
    do {
        uVar14 = ((int)cVar5 ^ uVar14) * 0x1000193;    // FNV-1a standard prime
        cVar5 = *pcVar13;
        pcVar13 = pcVar13 + 1;
    } while (cVar5 != '\0');
    if (uVar14 == 0xacc4f3b8) {                        // target: MessageBoxA (verified)
        // call resolved function
    }
}
```

Standard FNV-1a-32:
- offset basis = `0x811C9DC5`
- prime       = `0x01000193`

Potassium variant:
- seed (replaces offset basis) = **per-call-site** (`0x158423A9`, `0x4E81C8D2`, …)
- prime = `0x01000193` (unchanged)

The custom seed breaks signature grep against `mov r?d, 0x811C9DC5` — scanners hunting FNV-1a basis won't fire. Prime stays signature-visible but that alone is not enough for a reliable detection (compilers emit `*0x01000193` for other purposes).

## 3. Resolve-and-call tail

Once hash match:

```c
(*(code *)((ulonglong)
   *(uint *)((ulonglong)*(uint *)(lVar11 + 0x1c) + lVar4 +
            (ulonglong)*(ushort *)
             ((ulonglong)*(uint *)(lVar11 + 0x24) + lVar4 + uVar6 * 2) * 4
   ) + lVar4
))(0, puVar20, 0, 0x10);
```

Decoded:
- `AddressOfNameOrdinals[i]` = `ushort` at `DllBase + ExportDir[0x24] + i*2`
- `AddressOfFunctions[ord]`  = `uint`  at `DllBase + ExportDir[0x1C] + ord*4`
- resolved function VA = `DllBase + AddressOfFunctions[AddressOfNameOrdinals[i]]`

Standard ordinal-then-function RVA lookup. Four-argument call shape `(0, buf, 0, 0x10)` = `MessageBoxA(hWnd=0, lpText=buf, lpCaption=0, uType=MB_ICONERROR)`.

## 4. Two hashes resolved this fork

| seed         | hash       | API            | role                  |
|--------------|------------|----------------|-----------------------|
| `0x158423A9` | `0xACC4F3B8` | `MessageBoxA` | panic dialog          |
| `0x4E81C8D2` | `0xE97FCB37` | `ExitProcess` | panic abort           |

Brute-force verification (~110 common API-name candidates, standard Win32 + Nt* set, FNV-1a with each seed):

```
Seed 0x158423a9 -> target 0xacc4f3b8: MessageBoxA  HIT
Seed 0x4e81c8d2 -> target 0xe97fcb37: ExitProcess  HIT
```

FUN_18022a890 is therefore an **anti-tamper panic path**: on some integrity-check failure the code walks PEB -> finds MessageBoxA -> shows error -> walks PEB again -> finds ExitProcess -> kills the process. Two independent walks keep each call site self-contained (no shared resolved pointer) — resists post-first-use IAT hooks.

## 5. 36 PEB-walk sites inventory

From `mcp__rea__search_bytes` pattern `65 48 8B 04 25 60 00 00 00` (complete scan of all 8 segments, no cursor truncation):

| # hits | procedure       | notes                                           |
|--------|-----------------|-------------------------------------------------|
| 7      | FUN_18027e8d0   | hottest — multi-stage dispatcher                |
| 6      | FUN_18027f490   |                                                 |
| 4      | FUN_18022d300   |                                                 |
| 4      | FUN_18023d330   |                                                 |
| 3      | FUN_18027dd10   |                                                 |
| 2      | FUN_18022a890   | panic path (MessageBoxA + ExitProcess verified) |
| 2      | FUN_18022d8d0   |                                                 |
| 2      | FUN_18027f200   |                                                 |
| 1 each | FUN_180235330, FUN_18023ca30, FUN_180243450, FUN_180243f90, FUN_18029e4e0, FUN_1802c7580 | |

14 distinct procedures total. Range `0x18022a890` .. `0x1802c7580` — spans ~630KB of `.text`, so the primitive is scattered, not concentrated in one module.

Each call site has its own seed + target hash constant inlined as `mov r?d, imm32`. That means **~72 immediate-form hash constants** sit in `.text` (2 per site: seed + target). A follow-up fork could harvest them and brute-force every API name.

## 6. Relation to the 3273 GetModuleHandleA FF25 thunks (F19)

F19 reported 3273 `FF 25 [IAT_slot_for_KERNEL32!GetModuleHandleA]` jumps at `0x1803EB3B0`. Those are **MSVC compiler-emitted import thunks** for the declared import. They sit in `.text` as the address-taken form of the import.

But the PEB-walk primitive bypasses them entirely — every call site has its own inline module walk. The dense cluster of 3273 thunks is therefore **cosmetic / decoy**: looks like heavy GetModuleHandleA usage to a static scanner, but at runtime most of those thunks are never reached (the compiler emitted one per function that references `&GetModuleHandleA`, dead-code or inlined away).

Phase C implication: keep the compiler-emitted IAT thunks as cover. Do NOT actually call `GetModuleHandleA` for anything. Every module resolution goes through the inline PEB-walk.

## 7. LDR_DATA_TABLE_ENTRY offsets used

| offset | field                      | Potassium uses? |
|--------|----------------------------|-----------------|
| 0x00   | InLoadOrderLinks.Flink     | YES — walk      |
| 0x30   | DllBase                    | YES — hash target base |
| 0x48   | BaseDllName (UNICODE_STRING) | NO — name-based filter not used |
| 0x58   | FullDllName (UNICODE_STRING) | NO              |

Only DllBase and Flink. The walker does NOT filter by module name — it walks **every module** and for each tries hash-match against its exports. First match wins. That means a target API name like "VirtualAlloc" would be resolved from whichever module exports it first in load order (usually `ntdll.dll` or `kernel32.dll`).

This is important: **the walker does not specifically look for `RobloxPlayerBeta.exe`**. The scope-stated intent ("RobloxPlayerBeta module walk") is only one of the modules this primitive happens to iterate through. For Roblox-specific APIs (e.g. a `ScriptContext::` export), the same primitive would find them when the loop reaches `RobloxPlayerBeta.dll`.

## 8. Phase C clone recipe (byte-for-byte)

For `runtime/runtime.cpp` under the Potassium-copy pivot (`Plans/2026-11-29-potassium-copy-pivot.md`):

1. Emit the 96-byte prologue verbatim at every API resolution site (inline, not centralized — matches Potassium's inlined-primitive posture).
2. Per API, pick a random seed and pre-compute `fnv1a_pot(name, seed)` offline. Embed as `mov r9d, 0x<seed>` + `cmp eax, 0x<target>` in each call site.
3. Keep MSVC's declared IMPORT table for a decoy surface — our XOR-C4 post-link pass obfuscates those names at rest anyway (F07).
4. Never call the resolved function pointer through the IAT — always inline-call via the hash resolver.

MSVC inline asm doesn't allow raw x64 instructions; use a `.asm` sibling file assembled with MASM (`ml64.exe`). Or use `__readgsqword(0x60)` as the seed and let the compiler emit the rest from C — produces similar byte shape.

## 9. Open follow-ups (for other forks / future sessions)

- Harvest every `mov r?d, imm32` seed+target pair from the 36 sites → brute-force full API vocabulary. Cheap Haiku fork candidate.
- `FUN_18027e8d0` (7 hits) is the hottest site; worth a dedicated walk — likely does Roblox-specific resolution (ScriptContext, Luau globals).
- Cross-ref: Fork E (strings+data) found an FNV-1a resolver `FUN_1801307b0` — that one uses **standard** basis `0x811C9DC5` and hashes **STRINGS from the XOR-C4 UCRT name table**, not export names. Different primitive. Two coexisting hashers in Potassium: one for internal UCRT resolution, one for OS API resolution from PEB.

## 10. Byte-cite ledger

| claim | evidence |
|-------|----------|
| 36 PEB-walk hits | `ev_9e9da5afc1b294c6…` complete search `65 48 8B 04 25 60` |
| 96 bytes @ 0x18022b681 | `ev_647e81e677f4b122…` read `address=0x18022b681 length=96` |
| hash loop + seeds + targets | `ev_34f66a6f6d289e98…` pseudo-code FUN_18022a890 |
| hash algo verified | Python FNV-1a test this session: MessageBoxA = 0xACC4F3B8 (seed 0x158423A9), ExitProcess = 0xE97FCB37 (seed 0x4E81C8D2) |
| 160 bytes @ 0x18027e8d0 | `ev_d5cb453f5c9716cb…` — hottest site for follow-up |

Binary closed via `mcp__rea__close_binary`.
