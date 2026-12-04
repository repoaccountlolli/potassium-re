# R5-02 GetProcAddress 19 unresolved sites, outer Potassium.exe

Date: 2026-12-01. Method: pefile + capstone, per-function decode over all 71,455 .pdata entries (3,669,644 instructions), xref database (RIP-relative operands and direct call/jmp immediates), raw byte scans of .rdata/.data. No REA, no live run.
Target: `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe`, 28,502,528 bytes (size re-read this session). SHA256 not re-hashed here; R4-01 recorded prefix f598bb94.
Scratch scripts: `scratchpad\r502\` (db.py builds db.pkl; q*.py, thunk2.py, jt.py are the queries).

## 0. Bottom line

- The 19 sites are 5 wrapper functions (20 stub entries) plus 14 jmp-thunk tail sites. Re-tracing shows the 14 thunk sites are NOT 14 name lookups:
  - 12 thunk sites pass an **ordinal** (`mov edx, imm8`: 0x68, 0x84, 0x85, 0x87, 0x89) on two module-handle globals (A = `[0x1a31f28]`, B = `[0x1a32118]`). Those handle globals are **never written by any static code**. The 12 thunk functions have no static callers. Their names are NOT recoverable from this binary (section 4).
  - 1 site is a forwarder (0xafe990). It has 3 callers and yields **3 plaintext names**: `GetFileVersionInfoSizeW`, `GetFileVersionInfoW`, `VerQueryValueW` (version.dll / api-ms-win-core-version-l1-1-0.dll).
  - 1 site is a plaintext thunk (0xb006bd). It yields **1 plaintext name**: `GetCurrentProcessExplicitAppUserModelID` from `shell32.dll`.
- The 0xc4a200 wrapper is NOT a static-name site. It is Lua 5.1 `loadlib.c` (`lookforfunc`) reached from the Lua `loadlib` and `loader_C` paths. Its name and module come from Lua script strings (`luaopen_%s`, `package.loadlib` arg 2). See section 3.
- The 4 stub-reached wrappers (0xa70c60, 0xa7fdc0, 0xa92660, 0xabbd80) have **zero static callers** on every path checked (E8/E9, RIP-relative, absolute VA, 4-byte RVA, base-relative jump tables, XOR-keyed scan). Their names are not recoverable statically.
- Static resolved name count: 4 plaintext names (3 forwarder + 1 plaintext thunk). Nothing in the 4 is an inject primitive. No name in the static set matches VirtualAllocEx, WriteProcessMemory, CreateRemoteThread, NtMapViewOfSection, LdrLoadDll, NtUnmapViewOfSection, RtlCreateUserThread, NtQueueApcThread, SetThreadContext, ResumeThread.
- Open items that could hide an inject primitive: the 12 ordinals (module unknown, handles unwritten) and the 4 unreached wrappers (names unknown). Both are exactly the "not verified" class. Section 8.

## 1. PE facts (this session)

- ImageBase 0x140000000. Sections: .text RVA 0x1000 (VSize 0xe9f2c7); .rdata 0xea1000 (VSize 0xb8c2c0); .data 0x1a2e000 (VSize 0xb470); .pdata 0x1a3a000 (VSize 0xd1574); .rsrc 0x1b0c000; .reloc 0x1b28000.
- Data directories (index: RVA size):
  - EXPORT: RVA 0, size 0. **No exports** (forwarded-export hypothesis is closed).
  - IMPORT: RVA 0x1a29544, size 580. 517 imports, 28 DLLs (re-read this session). kernel32 count (131) NOT re-verified this session.
  - **DELAY_IMPORT: RVA 0, size 0. No delay-import directory.** No __delayLoadHelper2 redirection exists.
  - **BOUND_IMPORT: RVA 0, size 0.**
  - **TLS: RVA 0x1743980.** AddressOfCallBacks VA 0x140ea2a80 -> one callback VA 0x140b7c820 (RVA 0xb7c820), then NULL. The callback has 0 static callers and calls only `GetProcessHeap` (IAT 0xea1898) and `HeapFree` (IAT 0xea1900). It does not touch GetProcAddress.
  - **LOAD_CONFIG: RVA 0x1743640, size 320.** Field reads (layout cited against the SDK struct offsets):
    - SEHandlerTable 0x060 = 0, SEHandlerCount 0x068 = 0. No SafeSEH table.
    - GuardFlags 0x090 = 0x100 (IMAGE_GUARD_CF_INSTRUMENTED only). GuardCFFunctionTable 0x080 = 0, GuardCFFunctionCount 0x088 = 0. No CFG function table.
    - GuardEHContinuationCount 0x108 = 0.
    - DynValueRelocTable 0x0b8 = 0, HotPatch fields not present in size.
  - IAT data directory RVA 0xea1000 size 4360. GetProcAddress IAT slot 0xea1b18. LoadLibraryExW 0xea1b38, LoadLibraryW 0xea1748, LoadLibraryA 0xea1788, GetModuleHandleA 0xea1b08, GetModuleHandleW 0xea1a50, GetLastError 0xea1b20.
- Pointer slots outside the IAT (not imports): 0xea2108..0xea2148 holds 8-byte VAs to internal code (0x140e67b20, 0x140e6f0e0, 0x140e6f100, 0x140e6f2f0, 0x140e67200). 0xea2150..0xea22f8 holds ~60 more VAs into 0x140bb5c20..0x140bb6380 (not decoded). The call sites 0xafe829, 0xafe881, 0xafe8c0, 0xafea02 use slot 0xea2118 (-> 0x140e6f0e0), not GetProcAddress. These are static relocated pointers, not GPA results.

## 2. Call-site inventory (unchanged from R4-01, re-verified)

- 47 sites total: 33 direct `call [rip+disp]` and 14 `jmp [rip+disp]` tails. All 47 target IAT 0xea1b18. The 33 direct sites are R4-01's table (28 plaintext `lea rdx`, 5 register-passed). The 14 tails are section 4.
- Correction to R4-01 section 5: the tail-thunk JUMP addresses have zero callers, but two thunk FUNCTIONS are called by E8 (0xafe953 from 0xafe7a9, 0xb00691 from 0xb004bc). R4-01's "zero E8/E9 callers" is true for the jmp instruction addresses only.

## 3. The five register-passed wrappers

### 3.1 Wrapper 0xa70c60, 0xa7fdc0, 0xa92660, 0xabbd80 (stub-reached)

Shared shape (byte-cited in dis of each function):
- Module: a 10-byte range `[rcx, rcx+10)` for 0xa70c60 (0xa70c7a `mov [rbp-0x28],rcx`; 0xa70c7e `add rcx,0xa`; 0xa70c82 `mov [rbp-0x20],rcx`) and 0xabbd80 (0xabbd9a, 0xabbd9e, 0xabbda2). 0xa7fdc0 passes `edx=0xa` to helper 0x140b01df0 (0xa7fdda). 0xa92660 uses helper 0x140a92130 (not decoded further).
- Name: `rdx` = pointer (`mov rsi, rdx` at 0xa70c77 / 0xa7fdd7 / 0xabbd97), `r8` = length (`mov rdi, r8` at 0xa70c74 / 0xa7fdd4 / 0xabbd94). For 0xa92660 the name pointer is `r8` and the length is `r9` (0xa92674 `mov rdi,r9`; 0xa92677 `mov rsi,r8`).
- Calls: LoadLibraryW (IAT 0xea1748) on the module, then GetProcAddress (IAT 0xea1b18) with `rdx=rsi` (name).
  - 0xa70c60: LoadLibraryW at 0xa70cfb, GetProcAddress at 0xa70d0c (`mov rdx, rsi` at 0xa70d09).
  - 0xa7fdc0: LoadLibraryW at 0xa7fe4c, fallback LoadLibraryW at 0xa7fe60 (empty wide string at RVA 0x16c6724, first 8 bytes zero; the fallback runs only if the first load returns 0), GetProcAddress at 0xa7fe96.
  - 0xa92660: LoadLibraryW at 0xa926ed, GetProcAddress at 0xa926fe.
  - 0xabbd80: LoadLibraryW at 0xabbe1b, GetProcAddress at 0xabbe2c.
- Module-name length 10 is a claim from the range/edx read above. The 10-byte module is not decoded to a literal in this session.

Stub set (verified this session, `41 B8|B9 imm32 E9 rel32` with rel32 target = wrapper):

| wrapper | stubs (stub RVA: name length) | count |
|---|---|---|
| 0xa70c60 | 0xa7101e:17, 0xa7103e:16, 0xa7105e:23 (r8d) | 3 |
| 0xa7fdc0 | 0xa800ae:16, 0xa800ce:17 (r8d) | 2 |
| 0xa92660 | 0xa8f923:22, 0xa8f963:27, 0xa8f983:25, 0xa8fab3:18, 0xa8fb13:20, 0xa92d53:17, 0xa92d73:23, 0xa92d93:25, 0xa92db3:19, 0xa92dd3:30, 0xa92df3:23, 0xa92e13:16, 0xa92e33:26 (r9d) | 13 |
| 0xabbd80 | 0xabb22e:16, 0xabb24e:17 (r8d) | 2 |

Caller chain: NONE found.
- Stubs: E8/E9 to stub start, RIP-relative operand to stub, absolute VA8 in .rdata/.data/.pdata, 4-byte RVA anywhere, base-relative 32-bit jump table (24-entry scan over .rdata; 26 tables with >=6 entries landing on function starts, zero landing on any stub), XOR-keyed 8-byte and 4-byte scan (keys 0..255, repeated byte). Result: 0 hits for every stub.
- Wrapper starts: E8 count 0 (imm DB); RIP-relative 0; VA8 0.
- 4-byte RVA hits for each wrapper are two per wrapper: one in .pdata (the RUNTIME_FUNCTION begin entry) and one in .rdata that sits in an MSVC EH scope/unwind block (for 0xa70c60: `0x19f3aa8`, neighbours `0x0 0x1 0xffffffff 0xa70d90 0xa70c60 0xffffffff 0xa70d3b 0x0 0xa70d8e`). These are EH metadata, not dispatch pointers. The 0xa70d3b and 0xa70d8e values are not instruction starts.

Name-arg source: not traced. The stub supplies only the length. The name pointer `rdx`/`r8` must come from a caller that does not exist in the static image.

Verdict: the 4 wrappers and their 20 stubs are statically unreachable. Either dead code or reached through a runtime-written pointer. Not verified which.

### 3.2 Wrapper 0xc4a200 (Lua loadlib family, script-supplied names)

0xc4a200 (size 0x149):
- Arguments: rcx = Lua state (`mov rdi,rcx` at 0xc4a222), rdx = module path (`mov rbp,rdx` at 0xc4a20e), r8 = symbol name (`mov r14,r8` at 0xc4a20b).
- Calls: `LoadLibraryA(path)` at 0xc4a2da (`call [0xea1788]`, `rcx=rbp`), then `GetProcAddress(hmod, sym)` at 0xc4a30e (`call [0xea1b18]`, `rdx=r14`). Between them the cache `[rsi]` (0xc4a2cf-0xc4a2f0) holds the module.
- This is the Lua 5.1 `loadlib.c` `lookforfunc` shape, cross-checked by its error strings in .rdata: `LOADLIB: ` (RVA 0x160ca60), `_LOADLIB` (0x160ca78), `%s%s` (0x160ca6c), `'package.%s' must be a string` (0x160ca90), `\n\tno file '%s'` (0x160cab0), `error loading module '%s' from file '%s':\n\t%s` (0x160cac0), `luaopen_%s` (0x160cb00).

Callers of 0xc4a200 (3 direct, E8):
1. 0xc49836 in fn 0xc49800. Registered as `loadlib`: .rdata table at RVA 0x160c980 holds name ptr `0x14160ca08` -> "loadlib" and func VA `0x140c49800` at 0x160c988. Arguments: `0xbc7e70(L, 1, NULL)` (edx=1 at 0xc4980d, r8=0) gives the module string; `0xbc7e70(L, 2, NULL)` (edx=2 at 0xc4981d) gives the symbol string (rax -> r8 at 0xc4982d). These are Lua stack arguments supplied by the script.
2. 0xc49950 in fn 0xc49900. name = `0xc4a580(L, rsi)` at 0xc49942. 0xc4a580 is the `luaopen_%s` builder (format string RVA 0x160cb00 passed at 0xc4a5c2 to helper 0x140bc6cc0). Module = `0xc4a040(...)` result (0xc4992f, rdi).
3. 0xc49a0e in fn 0xc499bd. Same shape as (2), name from 0xc4a580 (0xc49a00), module from 0xc4a040 (0xc499ed).

Static references to the three caller functions:
- 0xc49800 (loadlib): VA8 at RVA 0x160c988 (luaL_Reg-style pair, name at 0x160c980). Reached.
- 0xc49900: VA8 at RVA 0x160c9f0 (in an unnamed array 0x160c9e0..0x160c9f8 that also holds 0xc49a60, 0xc498a0, 0xc49980). The array is consistent with Lua 5.1 `package.loaders` (the loader_C / loader_Croot family). Not verified which index is which.
- 0xc499bd: no VA8, no RIP reference, no direct call. Its only static appearance is as the end-of-range of 0xc49980 in a 4-byte range table at RVA 0x19555ec. Unreached.

Name-arg source (the answer to the 0xc4a200 question): the name is a Lua string argument (`loadlib` arg 2) or `luaopen_%s` built from the `require` module name. It is NOT a static constant.
- So the 5th wrapper contributes no static name to the set. It is a generic LoadLibraryA + GetProcAddress primitive whose inputs are script-controlled. Whether that Lua state is exposed to user scripts (i.e., whether the luaL_Reg table at 0x160c980 is registered into a live state) is NOT verified statically.

Security note (factual): this is a script-reachable LoadLibraryA(path) plus GetProcAddress(name) path. If the luaL_Reg table is registered, a script can load any DLL path it can name. Verify before shipping (registration site not found in this pass).

## 4. The 14 tail thunk sites

Each thunk site is `jmp [0xea1b18]` at the end of the function listed. Rows: thunk VA, enclosing function, what sets rcx/rdx, and what calls the function.

### 4.1 Ordinal family (12 sites, GetProcAddress(hmod, ordinal))

Pattern (all 12): `cmp [state],2` then `cmp [handle],0` (zero -> return 0), `mov rcx,[handle]`, `mov edx,IMM`, `jmp [0xea1b18]`. Error branch calls helper 0x140e917e0 (or 0x140e951f0) with msg object, then retries the same jump.

Ordinal = `rdx` immediate (values below 0x10000 are ordinals in GetProcAddress, per the Win32 documented contract; not re-verified on this machine).

| thunk VA | fn | handle | state | ordinal (edx) | fn callers |
|---|---|---|---|---|---|
| 0xa94228 | 0xa941f0 | A `[0x1a31f28]` | A `[0x1a31f30]` | 0x84 (0xa9421f) | none |
| 0xa9426e | 0xa941f0 | A | A | 0x84 (0xa94265) | none |
| 0xa942b8 | 0xa94280 | A | A | 0x85 (0xa942af) | none |
| 0xa942fe | 0xa94280 | A | A | 0x85 (0xa942f5) | none |
| 0xa94348 | 0xa94310 | A | A | 0x87 (0xa9433f) | none |
| 0xa9438e | 0xa94310 | A | A | 0x87 (0xa94385) | none |
| 0xa94488 | 0xa94450 | A | A | 0x68 (0xa9447f) | none |
| 0xa944ce | 0xa94450 | A | A | 0x68 (0xa944c5) | none |
| 0xab3a98 | 0xab3a60 | B `[0x1a32118]` | B `[0x1a32120]` | 0x84 (0xab3a8f) | none |
| 0xab3ade | 0xab3a60 | B | B | 0x84 (0xab3ad5) | none |
| 0xab3b28 | 0xab3af0 | B | B | 0x89 (0xab3b1f) | none |
| 0xab3b6e | 0xab3af0 | B | B | 0x89 (0xab3b65) | none |

Handle and state globals:
- A handle `0x1a31f28`, A state `0x1a31f30`, A message object `0x1a31f20` (all in .data). Read by the 8 A thunk functions (rip xrefs at 0xa94201, 0xa94218, 0xa9423e, 0xa9425e, 0xa94291, 0xa942a8, 0xa942ce, 0xa942ee, 0xa94321, 0xa94338, 0xa9435e, 0xa9437e, 0xa94461, 0xa94478, 0xa9449e, 0xa944be, plus state reads at 0xa941f4, 0xa9420b, 0xa94284, 0xa9429b, 0xa94314, 0xa9432b, 0xa94454, 0xa9446b).
- **No instruction writes either A global.** Full pdata xref DB: zero `mov [rip+X],reg` / `lea` / immediate reference to 0x1a31f28 or 0x1a31f30 outside those reads.
- B handle `0x1a32118`, B state `0x1a32120`, B message object `0x1a32110`. Same finding: reads only (0xab3a71, 0xab3a88, 0xab3aae, 0xab3ace, 0xab3b01, 0xab3b18, 0xab3b3e, 0xab3b5e; state 0xab3a64, 0xab3a7b, 0xab3af4, 0xab3b0b). **Zero writers.**
- Consequence on the static image: handle is 0 at every point, so every ordinal thunk returns 0 and never calls GetProcAddress. Whether the handles are written at runtime by code outside the static image is NOT verified.

Static reachability of the 12 functions:
- Function starts 0xa941f0, 0xa94280, 0xa94310, 0xa94450, 0xab3a60, 0xab3af0: zero E8, zero E9, zero RIP refs, zero base-relative table entries.
- Each function start IS stored as an 8-byte VA in .data (static pointers, not read by any RIP-relative instruction):
  - 0xa94310 at 0x1a31e98 and 0x1a31eb8; 0xa941f0 at 0x1a31ed8; 0xa94280 at 0x1a31ef8; 0xa94450 at 0x1a31f18; 0xab3a60 at 0x1a320e8; 0xab3af0 at 0x1a32108.
  - Slots 0x1a31e88..0x1a31f10 hold 0 in the static image and are read by `call rax` sites (0xa93d0b, 0xa93d67, 0xa93d76 etc.). These are runtime-filled slots, not the thunk slots. Not verified which slot maps to which thunk function.
- Conclusion: the ordinal family is statically dead as written. Live use requires either runtime handle writes (none in static code) or an indexed read of the .data record table (no such read found).

### 4.2 Forwarder (0xafe990, fn 0xafe953)

- Name: `mov rsi, rcx` at 0xafe958 (name = arg1). `mov rdx, rsi` at 0xafe988. `jmp [0xea1b18]` at 0xafe990.
- Module: `mov rcx, [0x1a39190]` at 0xafe97c. Null test at 0xafe983-0xafe986 (zero -> return 0).
- Module init: `cmp dword [0x1a39198], -1` at 0xafe9ab. If -1 path -> `call 0x140affb68` at 0xafe9b4 -> `mov [0x1a39190], rax` at 0xafe9b9. **This is the only writer of 0x1a39190 in the image.**
- 0xaffb68 (module loader, 0x3d bytes):
  - `lea rcx, L"api-ms-win-core-version-l1-1-0.dll"` (RVA 0x16de998) at 0xaffb6c, `call [0xea1b38]` (LoadLibraryExW) at 0xaffb7b.
  - Fallback `lea rcx, L"version.dll"` (RVA 0x16de9de) at 0xaffb8b, tail-jmp `[0xea1b38]` at 0xaffb9e.
  - Flags (rdx, r8) are inherited from the caller (0xafe9b4 setup not decoded).
- Callers of 0xafe953 (E8, 3 sites) in fn 0xafe7a9:

| call site | name arg (`lea rcx` before call) | name string (RVA) |
|---|---|---|
| 0xafe7d1 | 0xafe7ca -> 0x16de862 | `GetFileVersionInfoSizeW` |
| 0xafe7e0 | 0xafe7d9 -> 0x16de87a | `GetFileVersionInfoW` |
| 0xafe7ef | 0xafe7e8 -> 0x16de88e | `VerQueryValueW` |

- fn 0xafe7a9 (size 0x1aa, returns version info of the host exe): sole caller is 0xafebfb in fn 0xafea8a (size 0x189). 0xafea8a is called from 0xaffa2f and 0xaffa42 (fn 0xaff969).
- Supporting string: `\StringFileInfo\040904B0\ProductVersion` at RVA 0x16de89e, passed at 0xafe8ad. The version-read call at 0xafe8c0 goes through internal slot 0xea2118 (0x140e6f0e0), not GetProcAddress. Mapping slot 0xea2118 to VerQueryValueW is NOT verified.

Resolved: 3 plaintext names as above, module `version.dll` (or api-ms-win-core-version-l1-1-0.dll if that loads first; name API identical). These are version-info queries on the host exe, not inject primitives.

### 4.3 Plaintext thunk (0xb006bd, fn 0xb00691)

- `lea rcx, L"shell32.dll"` (RVA 0x16defd0) at 0xb00695. `xor edx,edx`, `mov r8d,0x800` at 0xb0069c/0xb0069e. `call [0xea1b38]` (LoadLibraryExW) at 0xb006a4. (0x800 = LOAD_LIBRARY_SEARCH_SYSTEM32 per Win32 documented flags.)
- `lea rdx, "GetCurrentProcessExplicitAppUserModelID"` (RVA 0x16defe8) at 0xb006af. `mov rcx,rax` at 0xb006b6. `jmp [0xea1b18]` at 0xb006bd.
- Caller: E8 at 0xb00674 in fn 0xb004bc (pdata size 0x1d5, re-read this session). fn 0xb004bc caller: E8 at 0xb00c34 in fn 0xb00bdd (size 0x2b3). fn 0xb00bdd callers: 0xb00a4b, 0xb00a82 (fn 0xb00911).

Resolved: `GetCurrentProcessExplicitAppUserModelID` from `shell32.dll`. Not in the explicit-check list.

## 5. Resolved name list (static, byte-cited)

| # | name | module | site | how resolved |
|---|---|---|---|---|
| 1 | GetFileVersionInfoSizeW | version.dll (via api-ms-win-core-version-l1-1-0 first) | 0xafe953 via call 0xafe7d1 | lea rcx -> 0x16de862 |
| 2 | GetFileVersionInfoW | same | 0xafe953 via call 0xafe7e0 | lea rcx -> 0x16de87a |
| 3 | VerQueryValueW | same | 0xafe953 via call 0xafe7ef | lea rcx -> 0x16de88e |
| 4 | GetCurrentProcessExplicitAppUserModelID | shell32.dll | 0xb006bd via call 0xb00674 | lea rdx -> 0x16defe8, module lea rcx -> 0x16defd0 (wide) |

Plus the R4-01 visible 28 names (unchanged, not re-read this session).

## 6. Explicit check (the 10 names from the brief)

| name | in static resolved set? | note |
|---|---|---|
| VirtualAllocEx | no | |
| WriteProcessMemory | no | |
| CreateRemoteThread | no | |
| NtMapViewOfSection | no | ntdll import list not enumerated in full (9 names seen, none of them this) |
| LdrLoadDll | no | |
| NtUnmapViewOfSection | no | |
| RtlCreateUserThread | no | |
| NtQueueApcThread | no | |
| SetThreadContext | no | |
| ResumeThread | no | |

- Static IAT check: no name in the kernel32 import list matches the first nine above. `VirtualProtect` IS a static kernel32 import (0xea17a0, R4-01). Not in the 19 sites.
- The 12 ordinal sites and the 4 unreached wrappers are NOT checked: their names are unknown. A hidden primitive would have to sit there. This check is therefore NOT complete.
- The Lua 0xc4a200 path accepts an arbitrary script-supplied name and path. For this set, the answer is "any name at runtime", not "none".

## 7. Additional checks requested in the brief

- Delay-import directory: absent (size 0). No __delayLoadHelper2 redirection.
- Bound-import directory: absent.
- TLS callbacks: one, 0xb7c820 (GetProcessHeap / HeapFree only).
- SEH handler table: absent (SEHandlerCount 0). x64 unwind via .pdata only.
- CFG function table: absent (GuardCFFunctionCount 0). GuardFlags 0x100 = instrumented, no table.
- Export forwarding: no exports at all.
- Thunk VA in CFG or other tables: none. Thunk function starts appear only as 8-byte VAs in .data (section 4.1).
- Hash/XOR name resolver: none on the path of any of the 19 sites. The 0xc4a200 path builds names with `lua_pushfstring` formats (luaopen_%s), not hashes.

## 8. Not verified / open

1. Ordinal family (12 sites): module behind handles A `0x1a31f28` and B `0x1a32118` is unknown. No static writer. The ordinals (0x68, 0x84, 0x85, 0x87, 0x89) cannot be mapped to names without the module. Candidate DLLs would need an offline export-ordinal dump from the exact DLL build; not done.
2. Ordinal family reachability: the 12 functions have no static callers and their VAs are stored in .data slots that no static instruction reads by RIP. Whether a runtime writer or an indexed read exists is not verified. This is the main gap.
3. Four stub-reached wrappers (20 stubs): zero static callers on every path checked. Their names are unknown.
4. 0xc49900, 0xc498a0, 0xc49980, 0xc49a60 and 0xc499bd: the Lua `package.loaders` registration is not byte-confirmed (array at 0x160c9e0 has no name slots). Indices not confirmed.
5. Lua loadlib registration: whether the luaL_Reg table at RVA 0x160c980 is registered into a runtime lua_State (and so script-reachable) is not verified in this pass.
6. Fallback module for 0xa7fdc0: empty wide string at RVA 0x16c6724. Not decoded beyond the zero bytes.
7. 0xa92660 module source (helper 0x140a92130) not decoded.
8. The 0xea2150..0xea22f8 table of internal code VAs (about 60 entries into 0x140bb5c20..0x140bb6380) is not decoded. It may be a second dispatch table that reaches the wrappers. Not checked.
9. SHA256 of the target was not recomputed this session.

## 9. Files

- Report: `C:\Users\dasti\Desktop\Potassium-RE\_gap_closure\2026-12-01-r5-02-getprocaddress-19-resolved.md` (this file).
- Scratch (not deliverables): `scratchpad\r502\db.py`, `db.pkl`, `q1.py`..`q18.py`, `thunk2.py`, `jt.py`, `wrap_dis.py`, `thunk_dis.py`, `dis_wrappers.txt`, `dis_thunks.txt`.
