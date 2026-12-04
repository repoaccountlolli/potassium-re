---
subject: PEB-walk FNV-1a export resolver — Potassium's primary API-resolution primitive
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
size: 10,548,736
sources: F09 (Enigma negative), F11 (XOR-C4 lazy-resolver negative), F51 (36-site PEB-walk catalog), F52 (gs:[0x60]+gs:[0x30] inventory), F152 (canonical walker FUN_18022d300), F163 (sites 13-24 resolved), F164 (sites 25-36 resolved)
dmca: 17 USC §1201(f) interop on owner-licensed binary
---

# PEB-walker and FNV-1a resolver

Potassium.dll resolves every "sensitive" Windows API through an **inline, hand-rolled PEB walk + FNV-1a-32 export-name hash resolver**, not through the IAT and not through `LoadLibrary`+`GetProcAddress`. The primitive is duplicated into every call site rather than factored into one resolver function — defeats signature scans that would catch a single resolver body.

Two negative findings underpin the design: Potassium is **not** Enigma/VMP-packed (F09) and there is **no** `xor al, 0xC4` lazy-resolver loop in `.text` at rest (F11). The XOR-C4 obfuscation of IMPORT names is cosmetic; real resolution goes through the PEB walk.

## 1. Negative evidence — what is NOT in Potassium.dll

### 1.1 Not Enigma / VMP / Themida packed (F09)

| Signal | Observed | Expected if packed |
|---|---|---|
| Section names | `.text .rdata .data .pdata .rsrc .reloc` (6 standard MSVC) | `.vmp0` / `.vmp1` or stealth-named |
| Plaintext `enigma` / `VMProtect` / `EP_` / `Themida` | **0 hits** | would leak runtime loader strings |
| XOR-0xC4 `enigma` (`a1 aa ad a3 a9 a5`) | **0 hits** | — |
| XOR-0xC4 `VMProtect` (`92 89 94 96 97 b0 a1 a0 b7`) | **0 hits** | — |
| File-wide entropy | **4.1726** over 10,548,736 bytes | 7.0–7.9 continuous |
| Continuous high-entropy run inside .text | **None** (63 low/medium blocks) | multi-MB high run |
| Procedures identified by Ghidra | **7,514** | dozens, mostly tiny stubs |
| `48 8B 04 CA FF E0` table-indexed VM dispatch | **0 hits** | classic VMP shape |

Only **one** 64 KB high-entropy block exists, at file offset `0x470000..0x480000` → VA ~`0x180471000..0x180481000` inside `.rdata`. Candidate identities: encrypted UNC function table, encrypted bytecode, or an AES/RC4 state+ciphertext container. Not code.

**Verdict:** body is normally-compiled MSVC code wrapped in XOR-0xC4 metadata obfuscation + one 64KB encrypted `.rdata` blob. No packer, no VM, no unpacker entry.

### 1.2 No `xor al, 0xC4` lazy resolver in `.text` at rest (F11)

Scanned `.text` (`0x180001000 .. 0x1803EADFF`, 4,103,680 B) for every byte-level XOR-0xC4 encoding:

| Opcode | Mnemonic | Hits | Classification |
|---|---|---|---|
| `34 C4` | `xor al, 0xC4` | 6 | **ALL false positives** (SIB/disp bytes, not opcodes) |
| `80 30 C4` | `xor byte ptr [rax], 0xC4` | 0 | — |
| `80 31 C4` | `xor byte ptr [rcx], 0xC4` | 0 | — |
| `80 32 C4` | `xor byte ptr [rdx], 0xC4` | 0 | — |
| `80 33 C4` | `xor byte ptr [rbx], 0xC4` | 0 | — |
| `80 F1 C4` | `xor cl, 0xC4` | 7 | ALL in `.rdata` (data, not code) |
| `80 34 ?? C4` | `xor byte [reg+reg], 0xC4` | 0 | SIB form |

Each `34 C4` candidate dissembled in context: at `0x1800D3110` it is the low byte of a RIP-relative displacement; at `0x1800FD440` it is the SIB byte of `lea r14,[r12+rax*8]`. Containing procedures are an LZ-style stream decoder, STL vector resize, a VM dispatcher, Luau VM control (`lua_resume`), a struct validator, and a registry walker — **none plausibly an IAT resolver**.

One PXOR-heavy routine `FUN_180077B10` (~50 PXOR hits in ~8 KB) is crypto, not import decoding — short strings don't need 200KB of SIMD xor.

### 1.3 How DllMain actually calls APIs — CFG-dispatched FF 15 through IAT

Searched `0x1803D7000..0x1803D8000` (DllMain region) for `FF 15`. First hit decoded:

```
0x1803d70aa:  ff 15 50 4f 01 00    call qword ptr [rip+0x14F50]
                                   → target slot VA = 0x1803d70b0 + 0x14F50 = 0x1803EC000
```

`0x1803EC000` is **`GuardCFDispatchFunctionPointer`** (posture ground-truth: SecurityCookie `0x1804DECC0`, `GuardCFCheckFunctionPointer` `0x1803EBFF0`, `GuardCFDispatchFunctionPointer` `0x1803EC000`). Every DllMain `FF 15` goes through the CFG dispatch slot, not raw IAT.

Canonical pattern for Potassium's CFG-dispatched IAT call:
```
mov rax, qword ptr [<IAT_SLOT_FOR_API>]    ; load API ptr from IAT
call qword ptr [rip+disp_to_0x1803EC000]   ; CFG dispatch
```

For that pattern to work, **something must have resolved the IMPORT dir before DllMain ran**. Normal Windows loader can't — IMPORT Name RVAs are XOR-C4'd / zeroed. The decryption lives either in a TLS callback (`0x1803B3418`), in a packed stub (none found), or **in the external loader that performs manual-map** (see sister doc `external-loader-and-injection.md`).

## 2. gs:[0x60] / gs:[0x30] inventory (F52)

Byte-searched `.text` for the two canonical PEB/TEB loads:

| Pattern | Decodes to | Semantic | Hits | Procs |
|---|---|---|---|---|
| `65 48 8B 04 25 60 00 00 00` | `mov rax, qword ptr gs:[0x60]` | TEB.ProcessEnvironmentBlock | **36** | 14 |
| `65 48 8B 04 25 30 00 00 00` | `mov rax, qword ptr gs:[0x30]` | TEB.Self | **17** | 11 |
| **Total gs: loads** | | | **53** | 22 unique |

Zero hits in `.rdata`, `.data`, `.pdata`, `.rsrc`, `.reloc`. All 53 live in `.text`.

### 2.1 PEB-walker hit distribution

| Proc | Hits | Notes |
|---|---:|---|
| `FUN_18027E8D0` | 7 | heaviest — multi-stage clipboard/UI dispatcher |
| `FUN_18027F490` | 6 | second heaviest |
| `FUN_18022D300` | 4 | **canonical module walker** (§4) + console init |
| `FUN_18023D330` | 4 | multi-mode walker |
| `FUN_18027DD10` | 3 | registry read triplet |
| `FUN_18022A890` | 2 | panic path (MessageBoxA + ExitProcess) |
| `FUN_18022D8D0` | 2 | sibling resolver variant |
| `FUN_18027F200` | 2 | UTF-8↔UTF-16 helper |
| `FUN_180235330`, `FUN_18023CA30`, `FUN_180243450`, `FUN_180243F90`, `FUN_18029E4E0`, `FUN_1802C7580` | 1 each | small resolvers |

14 distinct procedures total. VA range `0x18022A890..0x1802C7580` — ~630 KB of `.text`, scattered rather than concentrated.

### 2.2 TEB-walker hit distribution

| Proc | Hits | Notes |
|---|---:|---|
| `FUN_18023C760` | 3 | heaviest TEB-only walker |
| `FUN_18022D8D0` | 2 | also PEB |
| `FUN_18023CA30` | 2 | also PEB |
| `FUN_18023CBA0` | 2 | |
| `FUN_18023D330` | 2 | also PEB |
| `FUN_180219890` | 1 | **loader-comms entry** (§3) |
| `FUN_18022D300` | 1 | also PEB |
| `FUN_18023CE80`, `FUN_18023D010`, `FUN_18023D1A0` | 1 each | |
| `FUN_1803D65E0` | 1 | **`__security_init_cookie`** @ `0x1803D65ED` — confirms `/GS` ON |

### 2.3 TEB-walk use cases (byte-cited samples)

**Inline `GetCurrentProcessId`** at `0x18021A4C6` (in FUN_180219890):
```
0x18021a4c6: 65 48 8B 04 25 30 00 00 00   mov rax, gs:[0x30]        ; TEB
0x18021a4cf: 48 8B 58 40                  mov rbx, [rax+0x40]       ; TEB.ClientId.UniqueProcess (PID)
```
Hook on `GetCurrentProcessId` sees nothing.

**TEB → PEB → ProcessParameters write** at `0x18023C7D1` (in FUN_18023C760):
```
0x18023c7d1: 65 48 8B 04 25 30 00 00 00   mov rax, gs:[0x30]        ; TEB
0x18023c7da: 48 8B 48 60                  mov rcx, [rax+0x60]       ; TEB.ProcessEnvironmentBlock
0x18023c7de: 48 8B 51 20                  mov rdx, [rcx+0x20]       ; PEB.ProcessParameters
0x18023c7e2: 48 8B 05 07 C7 2B 00         mov rax, [rip+0x2BC707]   ; .rdata ptr load
0x18023c7e9: 48 8B 08                     mov rcx, [rax]
0x18023c7ec: 48 89 4A 10                  mov [rdx+0x10], rcx       ; WRITE to ProcessParameters+0x10
```
Two-step indirection (`gs:[0x30]+0x60` instead of direct `gs:[0x60]`) — signature-fuzzing variant. Writes to `ProcessParameters+0x10` — in RTL_USER_PROCESS_PARAMETERS layout this falls inside `CurrentDirectory.DosPath.Buffer` on Win10/11 x64 — **CurrentDirectory spoof candidate**. A sibling site `0x18023C8F1` writes `r15` to the same slot.

**`__security_init_cookie`** at `0x1803D65ED` (in FUN_1803D65E0):
```
0x1803d65ed: 65 48 8B 04 25 30 00 00 00   mov rax, gs:[0x30]        ; TEB
0x1803d65f6: 48 8B 48 08                  mov rcx, [rax+0x08]       ; TEB.StackBase
0x1803d65fa: 33 C0                        xor eax, eax
0x1803d65fc: F0 48 0F B1 0D DB 73 11 00   lock cmpxchg [rip+0x1173DB], rcx
```
Standard MSVC cookie-init — **confirms `/GS` ON**. Phase C must not pass `/GS-`.

## 3. The 36-site PEB-walk catalog

### 3.1 Prologue — 96-byte template (F51, byte-cited at 0x18022B681)

```
65 48 8B 04 25 60 00 00 00     mov rax, gs:[0x60]                  ; TEB -> PEB
48 8B 40 18                    mov rax, [rax+0x18]                 ; PEB.Ldr -> PEB_LDR_DATA
48 8B 40 10                    mov rax, [rax+0x10]                 ; InLoadOrderModuleList.Flink
0F 1F 40 00                    nop dword ptr [rax]
66 66 0F 1F 84 00 00 00 00 00  nop word ptr [rax+rax]
4C 8B 58 30                    mov r11, [rax+0x30]                 ; LDR_DATA_TABLE_ENTRY.DllBase
49 63 4B 3C                    movsxd rcx, dword ptr [r11+0x3C]    ; e_lfanew
41 8B 94 0B 88 00 00 00        mov edx, [r11+rcx+0x88]             ; DataDirectory[0].VA (Export dir RVA)
4A 8D 34 1A                    lea rsi, [rdx+r11]                  ; Export Directory VA
85 D2                          test edx, edx
74 5F                          jz +0x5F                             ; no exports -> next module
44 8B 56 18                    mov r10d, [rsi+0x18]                ; NumberOfNames
45 85 D2                       test r10d, r10d
74 56                          jz +0x56
8B 7E 20                       mov edi, [rsi+0x20]                 ; AddressOfNames RVA
49 03 FB                       add rdi, r11                         ; AddressOfNames VA
66 0F 1F 84 00 00 00 00 00     nop
41 FF CA                       dec r10d                             ; iterate names top-down
42 8B 0C 97                    mov ecx, [rdi + r10*4]              ; name RVA[i]
41 B9 A9 23 84 15              mov r9d, 0x158423A9                 ; FNV-1a-32 CUSTOM SEED
4C 8D 41 01                    lea r8, [rcx+1]                      ; start hash loop
```

Same 3-level walk after **every** gs:[0x60] load — verified at `0x18022B744`, `0x18022D332`, `0x18022D44B`, `0x180244053`, `0x18027EA71`, `0x18023D369` byte-identical.

### 3.2 LDR_DATA_TABLE_ENTRY offsets used

| Offset | Field | Potassium uses? |
|---|---|---|
| 0x00 | InLoadOrderLinks.Flink | **YES** — walk |
| 0x30 | DllBase | **YES** — hash target base |
| 0x48 | BaseDllName (UNICODE_STRING) | NO — name-based filter not used |
| 0x58 | FullDllName (UNICODE_STRING) | NO |

**The walker does NOT filter by module name.** It iterates every loaded module and for each, walks its export name table looking for a hash match. First module to export a hash-matching name wins. Robust against DLL renaming / unloading / reorder.

### 3.3 Hash algorithm — FNV-1a-32 with per-site custom seed

Standard FNV-1a-32:
- offset basis = `0x811C9DC5`
- prime = `0x01000193`

Potassium variant:
- seed (replaces offset basis) = **per-call-site** (`0x158423A9`, `0x4E81C8D2`, `0xCFCF5C4C`, …)
- prime = `0x01000193` (unchanged)

```c
uVar10 = <per-site seed>;
pcVar9 = name_va + 1;
cVar5 = *(char *)name_va;
if (cVar5 != '\0') {
    do {
        uVar10 = ((int)cVar5 ^ uVar10) * 0x1000193;
        cVar5 = *pcVar9++;
    } while (cVar5 != '\0');
    if (uVar10 == <per-site target>) {
        // found — call via AddressOfFunctions[AddressOfNameOrdinals[i]]
    }
}
```

The custom seed breaks signature grep against `mov r?d, 0x811C9DC5`. Prime `0x01000193` is byte-signatureable but compilers emit it for other purposes — weak detection.

**Resolve-and-call tail** (byte-cited in FUN_18022A890):
```c
(*(code *)((ulonglong)*(uint *)((ulonglong)*(uint *)(lVar11 + 0x1c) + lVar4 +
    (ulonglong)*(ushort *)((ulonglong)*(uint *)(lVar11 + 0x24) + lVar4 + uVar6 * 2) * 4) + lVar4))
    (0, puVar20, 0, 0x10);
```
Decoded: `AddressOfNameOrdinals[i]` (ushort, +0x24) → `AddressOfFunctions[ord]` (uint, +0x1C) → `DllBase + AddressOfFunctions[ord]` = resolved VA. Standard ordinal-then-function RVA lookup.

### 3.4 Full 36-site catalog (F51 + F163 + F164)

| # | VA | Containing fn | Seed | Target hash | Resolved API |
|---|---|---|---|---|---|
| 01 | `0x18022B681` | FUN_18022A890 | `0x158423A9` | `0xACC4F3B8` | **MessageBoxA** |
| 02 | `0x18022B744` | FUN_18022A890 | `0x4E81C8D2` | `0xE97FCB37` | **ExitProcess** |
| 03 | `0x18022D332` | FUN_18022D300 | — | `0x6FD2A04C` | **AllocConsole** |
| 04 | `0x18022D44B` | FUN_18022D300 | `0x5929AA4C` | `0x882BD9B0` | **GetStdHandle-wrap / freopen_s** |
| 05 | `0x18022D65C` | FUN_18022D300 | `0xE41FF7C1` | `0xDCE1ACFE` | **GetStdHandle(STD_ERROR_HANDLE)** |
| 06 | `0x18022D7DC` | FUN_18022D300 | `0xD31B5FD0` | `0xF4BFF4C2` | **GetConsoleMode** |
| 07 | `0x18022D912` | FUN_18022D8D0 | `0x683B0B0A` | `0xCC06B1FC` | **SetConsoleMode** (ENABLE_VIRTUAL_TERMINAL_PROCESSING=0x4) |
| 08 | `0x18022DA95` | FUN_18022D8D0 | — | — | (F162 scope) |
| 09 | `0x1802357CE` | FUN_180235330 | — | — | (F162 scope) |
| 10 | `0x18023CAA6` | FUN_18023CA30 | — | — | (F162 scope) |
| 11 | `0x18023D369` | FUN_18023D330 | — | — | **GetStdHandle(STD_OUTPUT_HANDLE=-11)** (F162) |
| 12 | `0x18023D4DC` | FUN_18023D330 | — | — | **FillConsoleOutputCharacterA** (F162) |
| 13 | `0x18023D5B1` | FUN_18023D330 | `0xCFCF5C4C` | `0x6E863451` | **FillConsoleOutputAttribute** |
| 14 | `0x18023D687` | FUN_18023D330 | `0xC6F59C9D` | `0x34BBD94D` | **SetConsoleCursorPosition** |
| 15 | `0x1802434B7` | FUN_180243450 | `0x65528BE5` | `0x76F039F6` | **rand** |
| 16 | `0x180244053` | FUN_180243F90 | `0x5F2F85EF` | `0x5D2BBC5A` | **BCryptGenRandom** |
| 17 | `0x18027DE3A` | FUN_18027DD10 | `0x83F98CF4` | `0x16B40213` | **RegOpenKeyExA** |
| 18 | `0x18027DF72` | FUN_18027DD10 | `0x186E4E17` | `0x8A5C9B76` | **RegQueryValueExA** |
| 19 | `0x18027E06B` | FUN_18027DD10 | `0x0D0A895D` | `0xB11C6272` | **RegCloseKey** |
| 20 | `0x18027EA71` | FUN_18027E8D0 | `0x39F47F26` | `0x0A5E8810` | **OpenClipboard** |
| 21 | `0x18027EB3B` | FUN_18027E8D0 | `0x95FA7CF4` | `0x879C2340` | **GlobalAlloc** |
| 22 | `0x18027ECA5` | FUN_18027E8D0 | `0x7F2BAC74` | `0x2D151534` | **GlobalLock** |
| 23 | `0x18027EE2D` | FUN_18027E8D0 | `0x29AE11E1` | `0x9B0067B6` | **GlobalUnlock** |
| 24 | `0x18027EED8` | FUN_18027E8D0 | `0xCB384CD7` | `0xF51C7629` | **SetClipboardData** (CF_UNICODETEXT=0x0D) |
| 25 | `0x18027EF8F` | FUN_18027E8D0 | `0xA4E81A64` | `0x947CC776` | **CloseClipboard** |
| 26 | `0x18027F035` | FUN_18027E8D0 | `0x52FE7CA2` | `0x08637653` | **GlobalFree** |
| 27 | `0x18027F26E` | FUN_18027F200 | `0x90843649` | `0x75775936` | **MultiByteToWideChar** (len-query) |
| 28 | `0x18027F361` | FUN_18027F200 | `0xF44D9F1D` | `0xCFE234FA` | **MultiByteToWideChar** (convert) |
| 29 | `0x18027F4D5` | FUN_18027F490 | `0x7259AB50` | `0xECD10C16` | **OpenClipboard** |
| 30 | `0x18027F58F` | FUN_18027F490 | `0x6602D341` | `0x9196163B` | **GlobalAlloc** |
| 31 | `0x18027F6F5` | FUN_18027F490 | `0x60428CA4` | `0xC65CCF24` | **GlobalLock** |
| 32 | `0x18027F872` | FUN_18027F490 | `0x00CF1B5D` | `0x25F568B2` | **GlobalUnlock** |
| 33 | `0x18027FACA` | FUN_18027F490 | `0xB0C948E1` | `0x43D27B77` | **CloseClipboard** |
| 34 | `0x18027FB75` | FUN_18027F490 | `0x9046453F` | `0xAFC814DA` | **GlobalFree** |
| 35 | `0x18029E4FB` | FUN_18029E4E0 | `0x773D94E9` | `0x81418998` | **GetModuleHandleA** |
| 36 | `0x1802C760A` | FUN_1802C7580 | `0x6F99A717` | `0x6BC9A082` | **GetModuleHandleA** |

Self-check:
```
fnv1a(0x158423A9, "MessageBoxA")        == 0xACC4F3B8   PASS
fnv1a(0x4E81C8D2, "ExitProcess")        == 0xE97FCB37   PASS
fnv1a(0x6602D341, "GlobalAlloc")        == 0x9196163B   PASS
fnv1a(0x773D94E9, "GetModuleHandleA")   == 0x81418998   PASS
```

Dictionary used: 15,052 unique export names from 35 System32 DLLs. Harness at `scratchpad\fnv_brute_full.py`.

### 3.5 Per-site randomization

Three API names repeat with completely different (seed, hash) pairs:

| API | Site A | Site B |
|---|---|---|
| CloseClipboard | `0xA4E81A64 → 0x947CC776` (#25) | `0xB0C948E1 → 0x43D27B77` (#33) |
| GlobalFree | `0x52FE7CA2 → 0x08637653` (#26) | `0x9046453F → 0xAFC814DA` (#34) |
| MultiByteToWideChar | `0x90843649 → 0x75775936` (#27) | `0xF44D9F1D → 0xCFE234FA` (#28) |

Seed is randomized **per call site**, not per API. A YARA rule that keys on a specific (seed, hash) pair catches at most one of 36 sites.

### 3.6 Function-group interpretation

- **FUN_18022D300** (sites 3-6, 7): console-init — AllocConsole → GetStdHandle → GetConsoleMode → SetConsoleMode with `ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004`. VT-100 debug/log console.
- **FUN_18022A890** (sites 1-2): panic dialog — MessageBoxA(`MB_ICONERROR|MB_OK = 0x10`) → ExitProcess(0). Trigger is malformed-JSON parse error inside an IPC command handler (see `memory-and-handle-primitives.md` §F151), NOT anti-tamper.
- **FUN_18023D330** (sites 11-14): console-clear routine — GetStdHandle → GetConsoleScreenBufferInfo → FillConsoleOutputCharacterA (' ') → FillConsoleOutputAttribute (0x07 default white) → SetConsoleCursorPosition({0,0}).
- **FUN_180243450** (site 15): random-ASCII-string generator — `rand()` + bonus-resolved `strlen` (seed `0x64528A52` → hash `0x60BF7FFC`) at non-counted rcx walk `0x18024356A`.
- **FUN_180243F90** (site 16): CNG secure random — `BCryptGenRandom(NULL, &buf, size, BCRYPT_USE_SYSTEM_PREFERRED_RNG = 0x02)`.
- **FUN_18027DD10** (sites 17-19): registry read triplet — `RegOpenKeyExA(HKEY_LOCAL_MACHINE, lpSubKey, 0, KEY_READ=0x20019, &hKey)` → `RegQueryValueExA(hKey, lpValueName, NULL, NULL, lpData, &cbData)` → `RegCloseKey(hKey)`. ANSI variant with XOR-decrypted subkey string.
- **FUN_18027E8D0** (sites 20-26): `getclipboard`-shape path — OpenClipboard(NULL) → GlobalAlloc(GMEM_MOVEABLE=2, 2+2*strlen) → GlobalLock → GlobalUnlock → SetClipboardData(CF_UNICODETEXT, hMem) → CloseClipboard → GlobalFree.
- **FUN_18027F200** (sites 27-28): UTF-8↔UTF-16 helper — two-call idiom `MultiByteToWideChar(CP_UTF8, 0, src, -1, NULL, 0)` → alloca → `MultiByteToWideChar(CP_UTF8, 0, src, -1, buf, needed)`.
- **FUN_18027F490** (sites 29-34): `setclipboard(str)` Lua binding — full write sequence OpenClipboard → GlobalAlloc → GlobalLock → GlobalUnlock → (SetClipboardData outside these sites) → CloseClipboard → GlobalFree(error path).
- **FUN_18029E4E0 / FUN_1802C7580** (sites 35-36): isolated `GetModuleHandleA` lookups — "is module X loaded?" feature-availability probes.

### 3.7 Loader-filled XOR-C4 fn-ptr sentinels (F152)

Four direct call targets inside FUN_18022D300 appear as `0xC4C4C4C4C4XXXXXX` qwords at rest:

| At-rest qword | XOR `0xC4C4C4C4C4C4C4C4` | Likely post-loader resolve |
|---|---|---|
| `0xC4C4C4C4C4890DE8` | `0x000000000045CA2C` | `__acrt_iob_func(1)` → stdout FILE* |
| `0xC4C4C4C4C4890F14` | `0x000000000045CAD0` | `freopen_s(FILE**, "CONOUT$", "w", stdout)` |
| `0xC4C4C4C4C4897C8C` | `0x000000000045B348` | `kernel32!lstrcmp*` / STATUS check |
| `0xC4C4C4C4C489733C` | `0x000000000045B7F8` | `ExitProcess` / `_invoke_watson` |

Loader-filled slots — at rest they sit as the `0xC4` sentinel marker. Runtime patches them with real VAs after Potassium.dll is mapped.

### 3.8 Stack-built strings (never in `.rdata`)

Inside FUN_18022D300, every console-init string is built on the stack via `mov qword [rsp+N], imm64`:

| Local | Imm value | ASCII LE | Decoded |
|---|---|---|---|
| `local_78` | `0x7569737361746F50` | `50 6F 74 61 73 73 69 75` | `"Potassiu"` |
| `uStack_70` | `0x6D` | `6D` | `"m"` — joined = **`"Potassium"`** |
| `local_68` | `0x2454554F4E4F43` | `43 4F 4E 4F 55 54 24` | **`"CONOUT$"`** |
| `local_78` | `0x244E494E4F43` | `43 4F 4E 49 4E 24` | **`"CONIN$"`** |
| `local_78` | `0x77` | `77` | `"w"` (fopen mode) |
| `local_68` | `0x72` | `72` | `"r"` (fopen mode) |

Grep against the DLL at rest will **miss** `Potassium`, `CONOUT$`, `CONIN$` entirely.

### 3.9 Missed rcx-variant PEB walk (F164 §6)

F51's search pattern `65 48 8B 04 25 60 00 00 00` matches only the `rax`-destination encoding. One `rcx`-destination hit observed at **`0x18027F7B4`**:
```
65 48 8B 0C 25 60 00 00 00     mov rcx, gs:[0x60]     ; modRM 0x0C = rcx dst
```
A 37th PEB walk missed by F51's rax-only search. `rdx` and `rbx` variants returned 0 matches; `rcx` scan timed out before completing full count. Follow-up fork should re-run with the broader pattern against SHA `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233`.

## 4. Canonical module walker — FUN_18022D300 (F152)

The subsystem at `0x180219890..0x1802C760A` contains 13 top-level procs using gs:[0x60] (35 hits total across them). First proc **FUN_180219890** at the subsystem entry is NOT a walker — it's a `ClientId`-based PID reader + JSON message builder for loader comms (see §5).

**FUN_18022D300 is the canonical template.** Pseudocode walk:

### 4.1 PEB.Ldr pointer chase
```c
puVar7 = *(undefined8 **)(*(longlong *)((longlong)ProcessEnvironmentBlock + 0x18) + 0x10);
```
| Deref | Offset | Target |
|---|---|---|
| `ProcessEnvironmentBlock` | — | `gs:[0x60]` = PEB base |
| `PEB + 0x18` | +0x18 | `PEB.Ldr` (PPEB_LDR_DATA) |
| `*(Ldr + 0x10)` | +0x10 | `Ldr.InLoadOrderModuleList.Flink` |

Per-module:
- `puVar7 = (undefined8 *)*puVar7;` → walk Flink chain
- `lVar2 = puVar7[6];` → `*(entry + 0x30)` = **`LDR_DATA_TABLE_ENTRY.DllBase`**

### 4.2 Export directory walk
```c
uVar10 = *(uint *)(lVar2 + 0x88 + (longlong)*(int *)(lVar2 + 0x3c));
lVar1 = (ulonglong)uVar10 + lVar2;                   // ExportDir VA
uVar12 = (ulonglong)*(uint *)(lVar1 + 0x18);         // NumberOfNames
```
- `DllBase + 0x3C` → `e_lfanew`
- `+ 0x88` → `DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress`
- `+ 0x18` → `NumberOfNames`
- `+ 0x1C` → `AddressOfFunctions`
- `+ 0x20` → `AddressOfNames`
- `+ 0x24` → `AddressOfNameOrdinals`

### 4.3 `/GS` cookie prologue
```c
plVar3 = DAT_1804F8EF0;                                  // once-flag global (BSS)
if (*DAT_1804F8EF0 != 0) return;                         // "already initialized" early-out
local_40 = DAT_1804DECC0 ^ (ulonglong)auStack_a8;        // /GS cookie xor rsp
```

MSVC default cookie global `DAT_1804DECC0`.

## 5. FUN_180219890 — loader-comms entry, NOT a walker (F152 §3)

Subsystem entry proc at `0x180219890..0x18021A873` (4068 bytes) does two things:

**(a)** First half: ~3.5 KB byte-stream deobfuscator state machine comparing `uVar16 - uVar18` against constants `0x1000`, `0x1050`, `0x1250`, `0x1412`, `0x142A`, `0x1438`, `0x1450`. Decodes a buffer at `[&local_108..+0x10]` byte-by-byte with mixed add/xor/mask steps. Custom LZ-like or wire-protocol decoder for incoming messages from the loader.

**(b)** Second half from `LAB_18021A4B0`: builds nlohmann::json `{authed: false, type: "pid", pid: <N>}` and ships via some RPC:
```c
local_c8  = 0x646568747561;    // "authed" (61 75 74 68 65 64)
local_118 = 0x65707974;        // "type"   (65 70 79 74)
local_118 = 0x646970;          // "pid"    (64 69 70)
pvVar5    = ClientId.UniqueProcess;    // TEB.ClientId.UniqueProcess = PID
apvStack_128[0] = pvVar5;
...
(*(code *)0xc4c4c4c4c4890ee2)(0, 0, FUN_1802219D0, uVar10);    // likely CreateThread
```

Ships the PID over the DLL↔EXE ixws channel (see `external-loader-and-injection.md` F250). Uses `ClientId.UniqueProcess` at TEB + 0x40 = `gs:[0x30]+0x40` directly, bypassing `GetCurrentProcessId`.

## 6. Relation to the 3273 GetModuleHandleA FF25 thunks (F51 §6)

F19 reported 3273 `FF 25 [IAT_slot_for_KERNEL32!GetModuleHandleA]` jumps at `0x1803EB3B0`. Those are **MSVC compiler-emitted import thunks** for the declared import — address-taken form.

The PEB-walk primitive **bypasses them entirely**. Every call site has its own inline module walk. The 3273-thunk cluster is **cosmetic / decoy**: looks like heavy GetModuleHandleA usage to a static scanner, but at runtime most of those thunks are never reached.

## 7. Coexisting hash primitives

Two separate FNV-1a instances in Potassium, both using prime `0x01000193`:

1. **This primitive** — Windows API resolution via PEB-walk. Per-call-site custom seed.
2. **Luau TString intern** — `FUN_1801307B0`, standard seed `0x811C9DC5`. Operates on strings in the XOR-C4 UCRT name table, not export names. Distinct primitive.

## 8. Phase-C clone recipe

For runtime.dll under the Potassium-copy pivot:

1. **Emit the 96-byte prologue verbatim** at every API resolution site (inline, not centralized — matches Potassium's inlined-primitive posture).
2. **Per API, pick a random seed** and pre-compute `fnv1a_pot(name, seed)` offline. Embed as `mov r9d, 0x<seed>` + `cmp eax, 0x<target>` in each call site.
3. **Keep MSVC's declared IMPORT table as decoy surface** — the post-link XOR-C4 pass obfuscates those names at rest anyway.
4. **Never call the resolved function pointer through the IAT** — always inline-call via the hash resolver.
5. **Do NOT import `GetModuleHandleA` for self-locate** — inline `gs:[0x60] → Ldr → InLoadOrderModuleList → DllBase` byte sequence instead.
6. **Do NOT import `GetCurrentProcessId` / `GetCurrentThreadId`** — inline `gs:[0x30]+0x40` (9+4 bytes).
7. **Stack-build filenames/strings** via `mov qword [rsp+N], imm64`. Never embed in `.rdata`.
8. **XOR-C4 fn-ptr resolver slots** — ship as `0xC4C4C4C4C4XXXXXX` qwords; loader resolves at manual-map time.
9. **`/GS` ON** — reconfirmed via `__security_init_cookie` at `0x1803D65ED`. Keep `/GS`, not `/GS-`.
10. **Expect ~10-15 procs** that each use this walker pattern (console init, module hiding, PEB unlink, thread hiding, debug console retarget, clipboard, UTF-8/16, registry read). Each proc = 1 Ldr walk + N hash lookups. ~50+ kernel32/ntdll APIs resolvable this way.

MSVC inline asm doesn't allow raw x64 instructions; use a `.asm` sibling assembled with MASM, or `__readgsqword(0x30)` / `__readgsqword(0x60)` intrinsics plus `/O2` to produce the same byte shape.

## 9. Harvested but unresolved — follow-ups

- Sites 1-12 (except 1, 2, 11) — F162's scope, not resolved in F51/F163/F164.
- Full count of `rcx`/`rdx`/`rbx`-destination PEB loads — F164's rcx scan incomplete; `0x18027F7B4` the one confirmed extra site.
- `FUN_18027E8D0` (hottest, 7 hits) — likely does Roblox-specific resolution (ScriptContext, Luau globals).
- `FUN_180077B10` (PXOR-heavy, ~50 hits in ~8 KB) — crypto/hash primitive, needs symbol match vs SHA/AES/ChaCha25519 / curve25519.
- The 64 KB high-entropy blob @ file offset `0x470000` (VA ~`0x180471000..0x180481000`) — xref-into-blob fork candidate to find the decoder.

## 10. Evidence anchors

| Claim | Source |
|---|---|
| 36 PEB-walk hits + enumeration | F51 `search_bytes` ev_9e9da5afc1b294c6…, F52 ev_b4f49bec… / ev_9e8541fd… |
| 96-byte prologue @ 0x18022B681 | F51 ev_647e81e677f4b122… |
| FNV-1a prime 0x01000193 | F51 ev_34f66a6f6d289e98… (pseudo-code FUN_18022A890) |
| Hash verification pairs | F51 + F163 + F164 — Python harness this session |
| gs:[0x60] / gs:[0x30] counts | F52 — `mcp__rea__search_bytes` |
| CFG dispatch slot 0x1803EC000 | F11 — read at 0x1803D70AA |
| Zero `xor al, 0xC4` in `.text` | F11 — byte-pattern sweep over 4,103,680 B |
| File entropy 4.1726 | F09 — `inspect_byte_entropy` whole file |
| 64 KB high-entropy blob | F09 — HIGH run at file offset 4,653,056..4,718,592 |
| Procedure count 7,514 | F09 — `binary_overview` |
| Canonical walker pseudocode | F152 — `procedure_pseudo_code FUN_18022D300` |
| XOR-C4 fn-ptr sentinels | F152 — bytes @ 0x180485B28+ |
| Stack-built "Potassium"/"CONOUT$" | F152 — qword immediates in FUN_18022D300 |
| /GS cookie init | F52 — read_bytes @ 0x1803D65ED ev_cb293f20… |
| CurrentDirectory spoof candidate | F52 — read_bytes @ 0x18023C7D1 ev_a4312f89… |
| Resolved API hashes (sites 13-36) | F163 + F164 — brute-force vs 670-name / 15,052-name dictionary |

Binary closed via `mcp__rea__close_binary`.
