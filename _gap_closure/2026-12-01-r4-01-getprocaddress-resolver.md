# R4-01 GetProcAddress call-site classification, outer Potassium.exe

Date: 2026-12-01. Method: pefile + capstone (per-function decode via .pdata), byte-cited. No REA.
Target: `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe`, SHA256 `f598bb944f5b83171dddd29e2633c1be0e37c9e9b1ae7d22d41d4843897259d1` (prefix f598bb94 confirmed), 28,502,528 bytes.

## 0. Bottom line

- 47 GetProcAddress code refs confirmed: 33 `FF 15 disp32` (`call [rip+disp]`) + 14 `48 FF 25 disp32` (`jmp [rip+disp]` tail thunks). All 47 resolve to the kernel32 IAT slot RVA `0xea1b18`.
- 28 of 33 direct sites take a plaintext ASCII name (`lea rdx,[rip+X]` into .rdata). None of the 28 is an inject primitive.
- 5 direct sites pass the name in a register loaded from the enclosing wrapper parameter. Those 5 wrappers have no statically reachable callers, so their names are not readable from the static binary.
- 14 jmp-thunk sites have zero static callers and zero data references, so their name args are not recoverable from static code.
- Hashed/XOR name resolver: NOT FOUND. No code path hashes a name before GetProcAddress. Hash-constant and hash-table tests are negative (section 6).
- Round-3 claim "47 refs, zero inject imports" holds for the kernel32 IAT (ntdll not checked). The 19 unresolved names (5 register-passed + 14 thunks) are the only place a hidden inject primitive could sit. Not verified either way.

## 1. PE facts (pefile, this session)

- ImageBase 0x140000000, AddressOfEntryPoint RVA 0xe673a0, imphash f74d89b5b630e867387f7f9e4c5b1454.
- Sections: .text RVA 0x1000 VSize 0xe9f2c7; .rdata RVA 0xea1000 VSize 0xb8c2c0; .data RVA 0x1a2e000; .pdata RVA 0x1a3a000 (71,455 RUNTIME_FUNCTION entries); .rsrc RVA 0x1b0c000; .reloc RVA 0x1b28000.
- Imports: 517 names across 28 DLL entries. kernel32.dll = 131 names. GetProcAddress IAT slot = RVA 0xea1b18 (found by name in the pefile import table). Also present: LoadLibraryA 0xea1788, LoadLibraryW 0xea1748, LoadLibraryExW 0xea1b38, GetModuleHandleA 0xea1b08, GetModuleHandleW 0xea1a50, VirtualProtect 0xea17a0.
- kernel32 import list (all 131 names printed this session) contains no VirtualAlloc, VirtualAllocEx, WriteProcessMemory, ReadProcessMemory, CreateRemoteThread. ntdll.dll (9 names) was not enumerated, so NtMapViewOfSection / LdrLoadDll absence is verified for kernel32 only.

## 2. Call-site inventory (47)

Method: byte-scan of .text for `FF 15` and `FF 25` whose rip-target = 0xea1b18 gives 47 hits. Each hit was then decoded inside its pdata function (capstone). A whole-.text linear sweep desynchronised in several regions and showed only 27 of the 33 direct calls, so per-function decode is the authority. All 33 direct calls decode as aligned instruction starts under per-function decode.

| # | RVA | kind | bytes | enclosing pdata func |
|---|---|---|---|---|
| 1 | 0xa680d2 | call [rip] | ff15409a4300 | 0xa68040-0xa6815a |
| 2 | 0xa6828a | call [rip] | ff1588984300 | 0xa68210-0xa682e7 |
| 3 | 0xa6848b | call [rip] | ff1587964300 | 0xa68410-0xa68512 |
| 4 | 0xa68593 | call [rip] | ff157f954300 | 0xa68520-0xa685f0 |
| 5 | 0xa70d0c | call [rip] | ff15060e4300 | 0xa70c60-0xa70d8f |
| 6 | 0xa7fe96 | call [rip] | ff157c1c4200 | 0xa7fdc0-0xa7feda |
| 7 | 0xa926fe | call [rip] | ff1514f44000 | 0xa92660-0xa92788 |
| 8 | 0xabbe2c | call [rip] | ff15e65c3e00 | 0xabbd80-0xabbe8a |
| 9 | 0xaff0bc | call [rip] | ff15562a3a00 | 0xafec13-0xaff203 |
| 10 | 0xaff10a | call [rip] | ff15082a3a00 | 0xafec13-0xaff203 |
| 11 | 0xaff158 | call [rip] | ff15ba293a00 | 0xafec13-0xaff203 |
| 12 | 0xaff6b6 | call [rip] | ff155c243a00 | 0xaff5e2-0xaff95f |
| 13 | 0xb00630 | call [rip] | ff15e2143a00 | 0xb004bc-0xb00691 |
| 14 | 0xb011d1 | call [rip] | ff1541093a00 | 0xb01194-0xb01362 |
| 15 | 0xb0131f | call [rip] | ff15f3073a00 | 0xb01194-0xb01362 |
| 16 | 0xb76610 | call [rip] | ff1502b53200 | 0xb765a0-0xb769c7 |
| 17 | 0xb7664a | call [rip] | ff15c8b43200 | 0xb765a0-0xb769c7 |
| 18 | 0xb766b0 | call [rip] | ff1562b43200 | 0xb765a0-0xb769c7 |
| 19 | 0xb766e3 | call [rip] | ff152fb43200 | 0xb765a0-0xb769c7 |
| 20 | 0xb76a6d | call [rip] | ff15a5b03200 | 0xb769d0-0xb76ed1 |
| 21 | 0xb76aa7 | call [rip] | ff156bb03200 | 0xb769d0-0xb76ed1 |
| 22 | 0xb76adf | call [rip] | ff1533b03200 | 0xb769d0-0xb76ed1 |
| 23 | 0xb76b90 | call [rip] | ff1582af3200 | 0xb769d0-0xb76ed1 |
| 24 | 0xb76d4b | call [rip] | ff15c7ad3200 | 0xb769d0-0xb76ed1 |
| 25 | 0xb76dc6 | call [rip] | ff154cad3200 | 0xb769d0-0xb76ed1 |
| 26 | 0xb8145d | call [rip] | ff15b5063200 | 0xb81430-0xb81490 |
| 27 | 0xb814ce | call [rip] | ff1544063200 | 0xb814a0-0xb81502 |
| 28 | 0xc4a30e | call [rip] | ff1504782500 | 0xc4a200-0xc4a349 |
| 29 | 0xe94cc6 | call [rip] | ff154cce0000 | 0xe94c90-0xe94e1a |
| 30 | 0xe94cde | call [rip] | ff1534ce0000 | 0xe94c90-0xe94e1a |
| 31 | 0xe94d16 | call [rip] | ff15fccd0000 | 0xe94c90-0xe94e1a |
| 32 | 0xe94d32 | call [rip] | ff15e0cd0000 | 0xe94c90-0xe94e1a |
| 33 | 0xe94d4e | call [rip] | ff15c4cd0000 | 0xe94c90-0xe94e1a |
| 34 | 0xa94228 | jmp [rip] thunk | 48ff25e9d84000 | 0xa941f0-0xa94275 |
| 35 | 0xa9426e | jmp [rip] thunk | 48ff25a3d84000 | 0xa941f0-0xa94275 |
| 36 | 0xa942b8 | jmp [rip] thunk | 48ff2559d84000 | 0xa94280-0xa94305 |
| 37 | 0xa942fe | jmp [rip] thunk | 48ff2513d84000 | 0xa94280-0xa94305 |
| 38 | 0xa94348 | jmp [rip] thunk | 48ff25c9d74000 | 0xa94310-0xa94395 |
| 39 | 0xa9438e | jmp [rip] thunk | 48ff2583d74000 | 0xa94310-0xa94395 |
| 40 | 0xa94488 | jmp [rip] thunk | 48ff2589d64000 | 0xa94450-0xa944d5 |
| 41 | 0xa944ce | jmp [rip] thunk | 48ff2543d64000 | 0xa94450-0xa944d5 |
| 42 | 0xab3a98 | jmp [rip] thunk | 48ff2579e03e00 | 0xab3a60-0xab3ae5 |
| 43 | 0xab3ade | jmp [rip] thunk | 48ff2533e03e00 | 0xab3a60-0xab3ae5 |
| 44 | 0xab3b28 | jmp [rip] thunk | 48ff25e9df3e00 | 0xab3af0-0xab3b75 |
| 45 | 0xab3b6e | jmp [rip] thunk | 48ff25a3df3e00 | 0xab3af0-0xab3b75 |
| 46 | 0xafe990 | jmp [rip] thunk | 48ff2581313a00 | 0xafe953-0xafe9ce |
| 47 | 0xb006bd | jmp [rip] thunk | 48ff2554143a00 | 0xb00691-0xb006cb |

Total = 47. Thunk targets asserted equal to 0xea1b18 in the script.

## 3. Visible names (28 direct sites, `lea rdx,[rip+X]` -> ASCII in .rdata)

All 28 strings were read byte-by-byte from .rdata (NUL-terminated printable ASCII). Module column = the LoadLibrary/GetModuleHandle argument traced from the nearest preceding call in the same function. "untraced" = not resolved per site.

| call RVA | name string RVA | name | module (traced) |
|---|---|---|---|
| 0xa680d2 | 0x16c3513 | SetWindowCompositionAttribute | user32.dll (LoadLibraryA) |
| 0xa6828a | 0x16c3513 | SetWindowCompositionAttribute | user32.dll (LoadLibraryA) |
| 0xa6848b | 0x16c3513 | SetWindowCompositionAttribute | user32.dll (LoadLibraryA) |
| 0xa68593 | 0x16c3513 | SetWindowCompositionAttribute | user32.dll (LoadLibraryA) |
| 0xaff0bc | 0x16dec28 | TryCreatePackageDependency | kernelbase.dll (GetModuleHandleW, wide arg) |
| 0xaff10a | 0x16dec62 | AddPackageDependency | kernelbase.dll (GetModuleHandleW, wide arg) |
| 0xaff158 | 0x16dec77 | GetCurrentPackageInfo | kernelbase.dll (GetModuleHandleW, wide arg) |
| 0xaff6b6 | 0x16deca8 | EventRegister | untraced |
| 0xb00630 | 0x16deda0 | GetCurrentApplicationUserModelId | Kernel32.dll (GetModuleHandleW, wide arg) |
| 0xb011d1 | 0x16df0b1 | CreateWebViewEnvironmentWithOptionsInternal | untraced |
| 0xb0131f | 0x16df1aa | DllCanUnloadNow | untraced |
| 0xb76610 | 0x172d117 | SymFromInlineContextW | untraced |
| 0xb7664a | 0x172d161 | SymGetLineFromInlineContextW | untraced |
| 0xb766b0 | 0x172d147 | SymAddrIncludeInlineTrace | untraced |
| 0xb766e3 | 0x172d103 | SymQueryInlineTrace | untraced |
| 0xb76a6d | 0x172d0b4 | SymGetOptions | dbghelp.dll (LoadLibraryA; only this site traced) |
| 0xb76aa7 | 0x172d0c2 | SymSetOptions | untraced |
| 0xb76adf | 0x172d0d0 | SymInitializeW | untraced |
| 0xb76b90 | 0x172d0df | SymGetSearchPathW | untraced |
| 0xb76d4b | 0x172d12d | EnumerateLoadedModulesW64 | untraced |
| 0xb76dc6 | 0x172d0f1 | SymSetSearchPathW | untraced |
| 0xb8145d | 0x172e115 | GetTempPath2W | kernel32 (GetModuleHandleA) |
| 0xb814ce | 0x172e123 | SetThreadDescription | kernel32 (GetModuleHandleA) |
| 0xe94cc6 | 0x16cc5e6 | WaitOnAddress | api-ms-win-core-synch-l1-2-0.dll (GetModuleHandleA) |
| 0xe94cde | 0x16cc5f4 | WakeByAddressSingle | untraced |
| 0xe94d16 | 0x16cc58a | NtCreateKeyedEvent | ntdll.dll (GetModuleHandleA) |
| 0xe94d32 | 0x16cc59d | NtReleaseKeyedEvent | untraced |
| 0xe94d4e | 0x16cc5b1 | NtWaitForKeyedEvent | untraced |

Visible sites counted: 28.

Name categories among the 28: window composition (4x SetWindowCompositionAttribute); AppModel/package (TryCreatePackageDependency, AddPackageDependency, GetCurrentPackageInfo, GetCurrentApplicationUserModelId); dbghelp Sym* (SymFromInlineContextW, SymGetLineFromInlineContextW, SymAddrIncludeInlineTrace, SymQueryInlineTrace, SymGetOptions, SymSetOptions, SymInitializeW, SymGetSearchPathW, SymSetSearchPathW, EnumerateLoadedModulesW64); synch/keyed-event (WaitOnAddress, WakeByAddressSingle, NtCreateKeyedEvent, NtReleaseKeyedEvent, NtWaitForKeyedEvent); misc (EventRegister, DllCanUnloadNow, CreateWebViewEnvironmentWithOptionsInternal, GetTempPath2W, SetThreadDescription). None is VirtualAlloc, WriteProcessMemory, CreateRemoteThread, NtMapViewOfSection or LdrLoadDll.

## 4. Register-passed sites (5) and their wrappers

Each site is `mov rdx, <reg>` followed by `call [GPA]`. The register was traced back to the wrapper prologue. In every case the name is a parameter of the enclosing wrapper.

| site RVA | wrapper | name source (byte cite) | length source | wrapper direct E8 callers | E9 stubs |
|---|---|---|---|---|---|
| 0xa70d0c | 0xa70c60 | `mov rsi, rdx` @0xa70c77 (rdx = arg2) | `mov rdi, r8` @0xa70c74 (r8 = arg3, used as length) | 0 | 3 |
| 0xa7fe96 | 0xa7fdc0 | `mov rsi, rdx` @0xa7fdd7 | `mov rdi, r8` @0xa7fdd4 | 0 | 2 |
| 0xa926fe | 0xa92660 | `mov rsi, r8` @0xa92677 (r8 = arg3) | `mov rdi, r9` @0xa92674 (r9 = arg4) | 0 | 13 |
| 0xabbe2c | 0xabbd80 | `mov rsi, rdx` @0xabbd97 | `mov rdi, r8` @0xabbd94 | 0 | 2 |
| 0xc4a30e | 0xc4a200 | `mov r14, r8` @0xc4a20b (prologue), `mov rdx, r14` @0xc4a308 | proc name = r8 (arg3); module = rdx (arg2, kept in rbp) | 3 (below) | 0 |

Stubs are `41 B8 imm32` (mov r8d) or `41 B9 imm32` (mov r9d) followed by `E9 rel32` into the wrapper. Stub start = jmp address - 6. Length = imm32.

- wrapper 0xa70c60 (r8d): stub 0xa7101e len 17; 0xa7103e len 16; 0xa7105e len 23.
- wrapper 0xa7fdc0 (r8d): 0xa800ae len 16; 0xa800ce len 17.
- wrapper 0xabbd80 (r8d): 0xabb22e len 16; 0xabb24e len 17.
- wrapper 0xa92660 (r9d): 0xa8f923 len 22; 0xa8f963 len 27; 0xa8f983 len 25; 0xa8fab3 len 18; 0xa8fb13 len 20; 0xa92d53 len 17; 0xa92d73 len 23; 0xa92d93 len 25; 0xa92db3 len 19; 0xa92dd3 len 30; 0xa92df3 len 23; 0xa92e13 len 16; 0xa92e33 len 26.

Static reachability of these stubs and wrappers, verified this session:

- E8 (call rel32) targeting any stub start or wrapper start: 0 hits (byte scan of .text, alignment-checked).
- E9 (jmp rel32) targeting wrappers: only the stubs above.
- rip-relative operands (lea/mov/call/jmp) targeting any stub or wrapper: 0 real hits. Candidate hits (k = 0..7 trailing bytes) were all E9 displacements of the stubs themselves or unrelated instructions, verified by decode.
- Absolute 8-byte pointers to any stub or wrapper in .rdata/.data/.pdata: 0.
- 4-byte RVA hits in .rdata/.pdata for wrappers 0xa70c60, 0xa7fdc0, 0xa92660, 0xabbd80 are MSVC SEH scope-table entries (begin=0, end=1, handler=-1, target=wrapper RVA). Example: wrapper 0xa70c60 at .rdata RVA 0x19f3aa8 with neighbours 0x0, 0x1, 0xffffffff, 0xa70d90. Not dispatch tables.
- Therefore the 5 wrappers are reachable only through the stub set, and the stub set has no static caller. Either the chain is dead code or it is entered through a runtime-built pointer. Not resolved here.

Wrapper 0xc4a200 (module = rdx, proc name = r8). Its 3 direct callers:

| caller | caller func | rdx (module) producer | r8 (name) producer |
|---|---|---|---|
| 0xc49836 | 0xc49800 | `mov rdx, rbx` @0xc49830; rbx = return of `call 0xbc7e70` (edx=1) @0xc49815 | `mov r8, rax` @0xc4982d; rax = return of `call 0xbc7e70` (edx=2) @0xc49828 |
| 0xc49950 | 0xc49900 | `mov rdx, rdi` @0xc4994a; rdi = return of `call 0xc4a040` @0xc4992f | `mov r8, rax` @0xc49947; rax = return of `call 0xc4a580` @0xc49942 |
| 0xc49a0e | 0xc499bd | `mov rdx, rsi` @0xc49a08; rsi = return of `call 0xc4a040` @0xc499ed | `mov r8, rax` @0xc49a05; rax = return of `call 0xc4a580` @0xc49a00 |

The names for this wrapper are returns of runtime calls (0xbc7e70 / 0xc4a040 / 0xc4a580), so they are data-driven. Their contents need a runtime trace or RE of those callees. Not done here.

## 5. Thunk sites (14), no static callers

Each is `48 FF 25 disp32` with disp target = 0xea1b18 (asserted by script). Static reference search for each thunk RVA: E8/E9 callers 0; rip-relative refs 0 (candidate hits decode-verified as false positives); absolute 8-byte pointers 0; 4-byte RVA entries in .rdata/.data/.pdata 0.

Thunk RVAs: 0xa94228, 0xa9426e, 0xa942b8, 0xa942fe, 0xa94348, 0xa9438e, 0xa94488, 0xa944ce, 0xab3a98, 0xab3ade, 0xab3b28, 0xab3b6e, 0xafe990, 0xb006bd.

Consequence: the 14 GetProcAddress name args cannot be read from static code. This is the largest unresolved set. An inject primitive hidden by this scheme would sit in this set or in the 5 wrapper chains. Verified by this sweep: none of the 28 visible names is an inject primitive.

## 6. Hash and XOR resolver tests

- FNV constants in .text (raw byte-pattern hit counts): fnv32 basis 0x811C9DC5 = 7; fnv32 prime 0x01000193 = 11; fnv64 basis 0xCBF29CE484222325 = 281; fnv64 prime 0x100000001B3 = 305.
- Co-location: none of the functions holding the FNV-constant hits is among the 26 pdata functions that contain a GetProcAddress site (checked with func_of).
- Name-hash test: FNV-1a 32, DJB2 and ROR13 hashed the export names of kernel32, kernelbase, ntdll, user32, ws2_32, advapi32, shell32, ole32, bcrypt and bcryptprimitives from C:\Windows\System32 (8,115 unique names). Matches against .text immediates or .rdata uint32s: 4 (FNV-1a), 6 (DJB2), 5 (ROR13). These are random collisions (expected about 8,115 x 2.2M / 4.3G = 4), not a resolver table. None of them is a plausible GetProcAddress name. The 25 visible names hash to 0 hits under all three functions.
- Run scan of .rdata for runs of >= 10 consecutive hash-shaped (non-pointer, > 32-bit) values: 12,353 u64 runs and 11,702 u32 runs, dominated by ASCII strings and tables. No table is tied to a resolver call site.
- Verdict: no hashed or XOR-keyed name resolver is visible for the 47 sites. The 5 wrappers (0xa70c60, 0xa7fdc0, 0xa92660, 0xabbd80, 0xc4a200) contain UTF-8 decode loops (`movsx eax, byte ptr [rsi+rdi-1]` at 0xa70ca0, `shl edx, 6` at 0xa70cdb, `and r8d, 7` / `shl r8d, 6` at 0xa70cc3-0xa70cc7), not hash loops. The 0xa70c60 wrapper decodes the name text, calls LoadLibraryW (`call [rip+0x430a47]` at 0xa70cfb resolves to IAT RVA 0xea1748) on the module string, then calls GetProcAddress with the raw name pointer (`mov rdx, rsi` at 0xa70d09).

## 7. Requested items

- Total GetProcAddress call sites: 47 (33 direct + 14 thunk jmp).
- Visible-name sites: 28 (section 3).
- Register-passed sites: 5 (section 4).
- Thunk sites: 14 (section 5).
- Hashed-site count: 0.
- Hashed-resolver proc VA: none found.
- Pre-computed hash table VA and count: none found.
- LoadLibrary name args: only traced as module producers for the 28 visible sites (section 3). Not classified as a separate set.

## 8. Top-10 hidden-API sites

No hashed API sites exist (hashed-site count 0), so no hash-to-name candidate list is produced. The unresolved set is the 19 sites in sections 4 and 5. Their names need either a runtime trace of the 5 wrappers and 14 thunks, or RE of the callees 0xbc7e70, 0xc4a040 and 0xc4a580 (section 4).

## 9. Not verified / open

- Whether the 14 thunks or 5 wrapper chains are reached at runtime through a pointer built in code absent from this static sweep. Not verified.
- Name strings for the 19 unresolved sites. Not verified.
- Callers of the enclosing functions c49800, c49900, c499bd (one level up from section 4). Not traced.
- ntdll and other DLL import lists beyond kernel32 were not enumerated for NtMapViewOfSection / LdrLoadDll.
- Scratch scripts (not deliverables): scratchpad g3_common.py, g5_classify.py, g7_callers.py, g8_stubs.py, g9_xref.py, g10_verify.py, g12_hash.py, g14_runs.py, g16_write.py.

