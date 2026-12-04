---
scope: Luau C-API footprint, VM-adjacent site catalog, lua_CFunction bodies, ABI reconciliation
binary: Potassium.dll (sha256 e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233)
merges: F15 bytecode fingerprint, F31 pcall sites, F32 resume sites, F33 pushcclosure sites, F34 CFunction bodies catalog, F34-candidates.tsv, F35 openlib sites, F36 globals, F37 TValue tag writes, F38 metatable ops, F39 error path, F246 Luau version pinpoint, F253 branch-B walk, F282 ABI reconciliation
---

# Luau C-API footprint + VM-site catalog

Everything about Potassium's Luau runtime surface. **Headline: 0 Luau-API name hits (plain, XOR-C4, FNV-1a 32/64) across ~65 names × 2 hash widths × 2 encodings.** Potassium does not call `lua_*` by name; it writes bytes into offsets of structs it finds via cb-install. 54 lua_CFunction body candidates found by prologue pattern.

## 1. Headline — no Luau-API names at rest

### 1.1 Zero-hit sweep (F31 + F32 + F33 + F35 + F36 + F38)

| Target name | Plain ASCII | XOR-C4 ASCII | UTF-16LE | FNV-1a 32 | FNV-1a 64 |
|---|---|---|---|---|---|
| `lua_pcall` / `luaD_pcall` / `pcall` / `xpcall` | 0 | 0 | 0 | 0 | 0 |
| `lua_resume` / `lua_yield` / `lua_newthread` / `lua_closethread` | 0 | 0 | 0 | 0 | 0 |
| `lua_pushstring` / `lua_pushcfunction` / `lua_pushcclosure` / `lua_pushnumber` / `lua_pushboolean` / `lua_pushnil` / `lua_pushinteger` / `lua_pushlightuserdata` / `lua_pushvalue` | 0 | 0 | 0 | 0 | 0 |
| `lua_getfield` / `lua_setfield` / `lua_gettable` / `lua_settable` / `lua_getglobal` / `lua_setglobal` / `lua_rawget` / `lua_rawset` / `lua_rawgetfield` / `lua_rawsetfield` / `lua_rawlen` / `lua_rawequal` / `lua_checkstack` | 0 | 0 | 0 | 0 | 0 |
| `lua_getmetatable` / `lua_setmetatable` / `luaL_getmetatable` / `luaL_setmetatable` / `luaL_newmetatable` / `lua_getreadonly` / `lua_setreadonly` | 0 | 0 | 0 | 0 | 0 |
| `luaL_openlibs` / `luaopen_*` (13 stdlib entries) / `luaL_newstate` / `lua_newstate` / `lua_close` / `lua_atpanic` / `luaL_register` / `luaL_openlib` / `luaL_setfuncs` | 0 | 0 | 0 | 0 | 0 |
| `lua_newuserdata` / `lua_newuserdatadtor` / `lua_newtable` / `lua_createtable` / `lua_gettop` / `lua_settop` / `lua_pop` / `lua_tostring` / `lua_tonumber` / `lua_tointeger` / `lua_toboolean` / `lua_tolstring` / `lua_tocfunction` / `lua_isnumber` / `lua_isstring` / `lua_isnil` / `lua_type` | 0 | 0 | 0 | 0 | 0 |
| `luaL_error` / `luaD_throw` / `luaL_argerror` / `luaL_checklstring` / `luaL_checknumber` / `luaL_checkinteger` / `luaL_checkudata` / `luaL_loadstring` / `luaL_loadbuffer` | 0 | 0 | 0 | 0 | 0 |
| `getrawmetatable` / `setrawmetatable` / `getrawfield` / `setrawfield` / `setreadonly` / `isreadonly` / `getfenv` / `setfenv` / `getgenv` / `hookmetamethod` | 0 | 0 | 0 | 0 | 0 |
| `luau_load` / `luau_compile` / `Luau::compile` | 0 | 0 | 0 | 0 | 0 |

Total queries: ~65 names × 2 hash widths × 2 XOR encodings × 2 ASCII encodings = ~500 searches. **All zero.** Every search returned `matches: []` with `complete: true`.

### 1.2 Bytecode magic bytes — also zero

| Signature | Bytes | Matches |
|---|---|---|
| `RBXL` (Roblox Luau serialized) | `52 42 58 4C` | **0** |
| `\x1BLuaQ` (Lua 5.1 compiled) | `1B 4C 75 61 51` | **0** |

No Luau/Lua bytecode blob at rest. If a VM were embedded it would carry at least one built-in script (stdlib stubs, print bridge) in bytecode form; none exists.

### 1.3 Interpretation

Potassium's at-rest posture on the Luau C-API is **nothing**. It does not:
- Import `lua_*` symbols statically (0 IAT)
- Hash `lua_*` names for dispatch (0 FNV-1a hit)
- Carry the strings for runtime resolution (0 plain, 0 XOR-C4)

It interacts with the host Luau VM through struct-offset writes installed by cb-install at the HOST's `global_State` callback slots (host's own code does the `lua_*` calls; Potassium only provides fn-ptrs the host invokes).

## 2. Hash algorithm fingerprints — ALL FOUR PRESENT (but not for Luau)

Potassium's hashers exist, but they're used for Windows UCRT API resolution + internal tables (F15, F19), not for Luau APIs:

### 2.1 FNV-1a 32-bit
- Seed `0x811C9DC5` (bytes `C5 9D 1C 81`): **5 hits** at `0x1801307cc`, `0x1801309e0`, `0x18015facc`, `0x18015fcf6`, `0x1801602de`
- Prime `0x01000193` (bytes `93 01 00 01`): ≥20 hits
- Canonical loop decoded at `FUN_1801307b0`:
```c
uVar8 = 0x811c9dc5;
if (uVar2 != 0) {
    uVar7 = 0;
    do {
        pbVar1 = (byte *)(uVar7 + *param_3);
        uVar7 = uVar7 + 1;
        uVar8 = (*pbVar1 ^ uVar8) * 0x1000193;
    } while (uVar7 < uVar2);
}
```
Bitmap-indexed open-addressing hash lookup via `uVar8 * -0x61c8864680b583eb >> shift`. **Used for Windows UCRT API resolution**, not Luau.

### 2.2 FNV-1a 64-bit
- Basis `0xCBF29CE484222325`: ≥20 hits at `0x180100a94`, `0x180101bda`, `0x180104deb` + dense cluster in `0x180100000..0x180114000`. Second hash family for longer keys (likely API-name resolution).

### 2.3 xxHash32
All five standard primes present in tight cluster `FUN_1801a8e40..FUN_1801ae580`:
| Prime | Value | Bytes (LE) | Representative hit |
|---|---|---|---|
| PRIME32_1 | 0x9E3779B1 | `B1 79 37 9E` | `0x1801a8f55` |
| PRIME32_2 | 0x85EBCA77 | `77 CA EB 85` | `0x1801abd8c` |
| PRIME32_3 | 0xC2B2AE3D | `3D AE B2 C2` | `0x1801ab8ce` |
| PRIME32_4 | 0x27D4EB2F | `2F EB D4 27` | `0x1801ab952` |
| PRIME32_5 | 0x165667B1 | `B1 67 56 16` | `0x1801ab921` |

### 2.4 xxHash64
Combined magic `0x9E3779B185EBCA87`: 4 hits at `0x1801ab8d8`, `0x1801aba0b`, `0x1801abb93`, `0x1801abd11`. Canonical xxHash64 verified at `FUN_1801ab8c0`. All 5 PRIME64 constants confirmed.

### 2.5 Luau's seeded string hash — NOT PRESENT
Luau's `luaS_hash` uses seed=1 or runtime-random. The FNV-1a found here uses classic `0x811C9DC5` — not Luau's. Rules out use for Luau string hashing.

## 3. The `"print"` literal + its one static reference (F36)

### 3.1 Luau stdlib global names in XOR-C4 string table at `0x18047F520..0x18047F5B8`

Standalone (null-padded) hits:
| Decoded | VA | XOR-C4 bytes |
|---|---|---|
| `string` | `0x18047F528` | `b7 b0 b6 ad aa a3 c4 c4` |
| `vector` | `0x18047F530` | `b2 a1 a7 b0 ab b6 c4 c4` |
| `print`  | `0x18047F59C` | `b4 b6 ad aa b0 c4 c4 c4` |
| `lower`  | `0x18047F5A4` | `a8 ab b3 a1 b6 c4 c4 c4` |
| `upper`  | `0x18047F5AC` | `b1 b4 b4 a1 b6 c4 c4 c4` |
| `type`   | `0x180481418` | `b0 b7 b4 a1 c4 c4 c4 c4` |
| `table`  | `0x180481A20` | `b0 a1 a2 a8 a1 c4 c4 c4` |

Format: **8-byte aligned slots, name followed by `0x00` padding, all XOR-C4 encoded**. Classic MSVC `luaL_Reg`-shape name table OR hash-set initializer where key length ≤ 7 characters.

### 3.2 Only ONE static reference to `"print"`

8-byte LE VA literal `9c f5 47 80 01 00 00 00` searched across entire 10.5 MB file: **0 hits**. No pointer table embeds this address.

`lea r64, [rip+disp32]` scan of `.text` for target `0x18047F59C`: **exactly 1 hit** at VA `0x18035B95B`.

### 3.3 Containing procedure `FUN_18035B7B0` is an identifier dispatcher, not `lua_getglobal`

`.pdata` entry 8534 → VA range `0x18035B7B0 – 0x18035BB0A`, 858 B, UnwindInfo RVA `0x4D2238`. Prologue bytes at `0x18035B7B6` = `48 83 ec 20 48 8b 05 ff 34 18 00 48 33 c4 48 89 ...` — standard MSVC leaf + `/GS` cookie prologue.

Site at `0x18035B95B`:
```asm
0x18035B954: 48 8d 15 ?? ?? ?? ??   lea rdx, [rip+...]      ; different string (identifier under test)
0x18035B95B: 4c 8d 05 3a 3c 12 00   lea r8,  [rip+0x123C3A] ; → 0x18047F59C = "print"
0x18035B962: 0f b6 04 0a            movzx eax, byte [rdx+rcx]
0x18035B966: 48 ff c1               inc rcx
0x18035B969: 41 3a 44 08 ff         cmp al, byte [r8+rcx-1]
0x18035B96E: 75 0b                   jne  +0x0b              ; mismatch
0x18035B970: 48 83 f9 07            cmp rcx, 7              ; 7-byte compare limit
0x18035B974: 75 ec                   jne  loop
0x18035B976: 41 8b c1                mov eax, r9d
0x18035B979: eb 05                   jmp  +0x05
0x18035B97B: 1b c0                  sbb eax, eax
0x18035B97D: 83 c8 01                or  eax, 1
0x18035B980: 85 c0                   test eax, eax
0x18035B982: 75 11                   jnz  +0x11
0x18035B984: c6 83 03 01 00 00 01   mov byte [rbx+0x103], 1 ; set "print" flag
0x18035B98B: b8 01 00 00 00         mov eax, 1
0x18035B990: e9 9e 01 00 00         jmp  +0x19E
```

**Byte-by-byte identifier compare against the fixed string `"print"`** (7-byte loop = `strlen("print")+2` or 7-slot inline capacity). On match, sets `byte [rbx+0x103] = 1` — a flag in some per-script/per-chunk descriptor.

**NOT `lua_getglobal(L, "print")`.** Potassium's own code is processing source/AST and tagging the current identifier as "print". The 858-byte procedure likely has a cascade of similar compares for `pcall`, `error`, `require`, `warn`, etc., and dispatches each to a different downstream handler.

## 4. TValue tag writes (F37) — 21 tt-at-+0xC sites

### 4.1 `mov dword [rdi+0xC], imm` (Luau canonical, tt at +0xC with `LUA_EXTRA_SIZE=1` → TValue = 16 B)

| Tag | Meaning | Sites found |
|---|---|---|
| 0 | nil | 1 (`0x18019a10c` in `FUN_18019a050`) |
| 1 | bool | 7 (6 in `FUN_18025d750`, 1 in `FUN_180357d00`) |
| 2 | lightuserdata | 1 (`0x1803580ab` in `FUN_180357d00`) |
| 3 | number | 2 (both in `FUN_180357d00`) |
| 4 | string | 3 (across `FUN_18019a470`, `FUN_18019a630`, `FUN_18019a6b0`) |
| 5 | table | 2 (`FUN_180199700`, `FUN_180357d00`) |
| 6 | function | 4 (2 in `FUN_18019a130`, 1 in `FUN_18019a050`, 1 in `FUN_180357d00`) |
| 7 | userdata | 1 (`0x18033cfe2` in `FUN_18033cf60`) |
| 8 | thread | 0 |
| 9 | vector | 0 |

**Total [rdi+0xC] tt writes: 21 sites across 9 distinct procedures.**

### 4.2 Alt-offset `[rdi+8]` writes — 5 sites, all in `FUN_180357d00`

Likely a TValue serializer that writes `ttag` into both value-union `+8` and tt `+0xC` (some Luau forks duplicate for fast type-tests).

### 4.3 Byte-form `C6 /r 08 imm8` writes — 0 hits

Potassium exclusively uses 4-byte `C7 /r 0C imm32` for tt writes (MSVC `/O2` default from `setXvalue()` macros).

### 4.4 Hotspots

| Proc | Role |
|---|---|
| `FUN_18025d750` | bool-only emitter — 6 tt=1 writes, nothing else |
| `FUN_18019a050..18019a705` | per-type push-helper cluster — tt=0/4/6 across 5 adjacent procs: pushnil + pushstring (3 variants) + pushcfunction (2 slots) |
| `FUN_18033cf60` | single tt=7 write — userdata emitter / `lua_newuserdata` wrapper |
| `FUN_180199700` | single tt=5 write — table emitter / `lua_newtable` wrapper |
| `FUN_180357d00` | universal TValue setter — writes BOTH +8 and +0xC with 7 distinct tags across ~324 B. May be Luau TValue ctor OR mbedTLS/JSON serializer with coincidentally-matching field layout (hypothesis unresolved) |

## 5. 54 lua_CFunction body candidates (F34)

### 5.1 Identification shape
L-capture prologue + int-return epilogue. Regex: `\x40\x53\x48\x83\xEC[\x08-\x50]\x48\x8B\xD9` (push rbx; sub rsp,N; mov rbx,rcx — L saved to rbx), followed anywhere in body by:
```
B8 00 00 00 00  48 83 C4 NN  5B C3   # return 0
B8 01 00 00 00  48 83 C4 NN  5B C3   # return 1
...
B8 04 00 00 00  48 83 C4 NN  5B C3   # return 4
33 C0  48 83 C4 NN  5B C3            # return 0 (xor-zero'd)
```

Hits: 221 L-capture prologue functions in `.text`. 54 match canonical int-return epilogue.

### 5.2 nresults distribution

| return N | Count | Likely roles |
|---|---|---|
| 0 | 32 | void UNCs: `cleardrawcache`, `delfile`, `setclipboard`, `queue_on_teleport`, ... |
| 1 | 19 | single-value UNCs: `getreg`, `getrawmetatable`, `isreadonly`, ... |
| 2 | 3 | pair-returners: candidates for `getgenv`, `hookfunction`, `pcall` wrappers |
| 3 | 0 | — |
| 4 | 0 | — |

**Phase-C corollary: clone can skip return-3/4 patterns. Zero such UNCs in Potassium.**

### 5.3 Size distribution

Range: 42 B … 1,961 B, median 303 B.

Large 1-returners cluster (candidates for `hookmetamethod` / `getrawmetatable` / `setrawmetatable`):
| VA | Size | nresults |
|---|---|---|
| `0x18026F8F0` | 1710 B | 1 |
| `0x18026F930` | 1646 B | 1 |
| `0x18026FC70` | 814 B | 1 |

Three pair-returners (candidates for hook/get-env primitives):
| VA | Size | nresults |
|---|---|---|
| `0x180309230` | 1786 B | 2 |
| `0x1803093D0` | 1370 B | 2 |
| `0x180309CF0` | 326 B | 2 |

Polymorphic constructor family (NOT UNC — same prologue `F6 C2 01 74 0A BA ??` with incrementing edx constant across 4 procs at `0x18025E560/590/5C0/5F0`) likely C++ `make_unique<T>` or Luau allocator wrappers.

Full 54-row TSV sidecar: `_sources/2026-11-29-F34-candidates.tsv` (va, size, nresults, has_call, head-24B hex).

### 5.4 IAT discipline — 0/221 use direct IAT

**Zero** L-capture functions make `FF 15 [rip+disp]` direct IAT calls in first 512 B. All calls route through:
- `E8 rel32` — intra-module relative (internal helper)
- `FF 25 [rip+disp]` — jump indirect via decrypted CFG dispatch table at `0x1803EC030` (F16)
- `FF D0`-shape — call-via-register (after hash → VA resolution)

Confirms F11: IAT lazy resolver is NOT in `.text` (lives in loader.exe). UNC bodies never touch IAT directly — they call through the resolved indirect dispatch mesh.

### 5.5 Not UNC — the 0x180118640..6B0 cluster adjacent to "print"

Walked as candidate UNC registration table. Disasm at `0x180118640`:
```
0x180118640: 84 d2 74 0a ba 20 00 00 00 e9 52 de 2b 00   test dl,dl; jz; mov edx,0x20; jmp 0x180136498
0x180118650: 48 8d 41 08 c3                              lea rax,[rcx+8]; ret   (trivial getter)
0x180118660: 48 8d 05 59 7f 3c 00 c3                     lea rax,[rip+.data+0x5C0]; ret  (const accessor)
0x180118670: 40 53 48 83 ec 20 48 8b 41 08 48 8b d9 ...  char-class predicate (movzx edx,[rax]; test dl,dl)
0x180118690: 48 69 4b 18 80 96 98 00                     imul rcx,[rbx+0x18],0x989680 (= 10,000,000 — FILETIME/100ns conversion, NOT Luau)
0x1801186A8: 48 8d 05 a9 70 36 00 48 89 02 ...           C++ copy-ctor for 0x28-byte class with vtable
```

Luau-internal utility functions (char-class predicates, time arithmetic, C++ RTTI/copy-ctor), NOT UNC lua_CFunctions.

## 6. Error path (F39) — delegated to host, never emitted from Potassium

### 6.1 Error vocabulary absent

| Luau term | XOR-C4 bytes | Hits |
|---|---|---|
| `stack` | `b7 b0 a5 a7 af` | 0 |
| `pcall` | `b4 a7 a5 a8 a8` | 0 |
| `xpcall` | `bc b4 a7 a5 a8 a8` | 0 |
| `luaL_error` | `a8 b1 a5 88 9b a1 b6 b6 ab b6` | 0 |
| `luaD_throw` | `a8 b1 a5 80 9b b0 ac b6 ab b3` | 0 |

Every Luau runtime error primitive that would normally leave an ASCII footprint is absent from Potassium's `.rdata`.

### 6.2 Exception strings that DO exist come from C/C++ libs

File offsets + XOR-C4-decoded sources:
- `0x1803fc08f` — libcurl CURLE_* (`given a bad argument`, `Failed binding local connection end`, `Number of redirects hit maximum amount`)
- `0x1803fc7c0` — libcurl CURLU (`ECH attempted but failed`, `Unknown error`, `An invalid CURLU pointer was passed as argument`)
- `0x1803fe060` — libcurl xfer-buffer (`attempt to borrow xfer_buf when already borrowed`, `could not allocate xfer_buf of %zu bytes`)
- `0x18040a230` — libcurl Happy-Eyeballs IPv4/IPv6 (`hard timeout of %dms reached`)
- `0x18040aa10` — libcurl SSL/PKCS5 (`Excessive username length for proxy auth`)
- `0x180408520` — libcurl FTP (`PSV attempt: exiting`, `Failed EPSV attempt`)
- `0x18040e2a0` — mbedTLS PK (`PK- Bad input parameters to function`, `PK- Read/write of file failed`)
- `0x180426520` — mbedTLS DTLS reassembly (`Reassembly of next message of size %zu/%zu with bitmap`)
- `0x180486560` — nlohmann JSON v3.12 (`attempting to parse an empty input`, `JSON...<U+%.4X>`)
- `0x180435cc0` — MSVC STL (`bad array new length`, `string too long`, `map/set too long`) + HTTP status codes (`Continue`, `Switching Protocols`, `Processing`)

### 6.3 C++ exception throw mechanism

Three-function MSVC `__CxxThrowException` path:

`FUN_180092890` — throw site (noreturn wrapper):
```c
void FUN_180092890(void) {
    undefined1 local_28 [40];
    FUN_180092860(local_28);                       // construct exception on stack
    FUN_1803d76ac(local_28, &DAT_1804d8f68);       // noreturn: throw
}
```

`FUN_180092860` — exception object ctor:
```c
undefined8 * FUN_180092860(undefined8 *param_1) {
    param_1[2] = 0;                                // trailing zero (error code slot)
    param_1[1] = &DAT_180435cc0;                   // message ptr ("bad array new length")
    *param_1  = &DAT_1803f3480;                    // vtable ptr
    return param_1;
}
```

`FUN_1803d76ac` — XOR-C4'd IAT thunk:
```c
void FUN_1803d76ac(...) {
    (*(code *)0xc4c4c4c4c4890cf6)(...);            // XOR-C4'd IAT slot payload
}
```
`0xc4c4c4c4c4890cf6 ^ 0xc4c4c4c4c4c4c4c4 = 0x000000000x4dc832` — resolved by Potassium's XOR-C4 lazy-resolver (lives in loader.exe). Semantically `__CxxThrowException@8`.

### 6.4 Vtable at `DAT_1803f3480` — std::exception-derived class

6 slots, each XOR-C4'd 8-byte VA:

| Slot | Raw 8 bytes | Decoded VA | Role |
|---|---|---|---|
| 0 | `d4 ec cd 44 c5 c4 c4 c4` | `0x180092810` | destructor (deleting) |
| 1 | `34 e3 cd 44 c5 c4 c4 c4` | `0x1800927f0` | `what()` → returns message ptr |
| 2 | `fc be 8d 44 c5 c4 c4 c4` | `0x180497a38` | RTTI type_info descriptor |
| 3 | `d4 bb db 44 c5 c4 c4 c4` | `0x1801f7f10` | operator delete (scalar) |
| 4 | `c4 bb db 44 c5 c4 c4 c4` | `0x1801f7f00` | operator delete (scalar, duplicate) |
| 5 | `4c 46 8d 44 c5 c4 c4 c4` | `0x180498288` | RTTI secondary / 2nd `what()` |

MSVC C++ `std::exception`-derived class with RTTI, consistent with `std::length_error` (derives from `std::logic_error` → `std::exception`).

### 6.5 Luau-level errors route to host

When a Potassium UNC (e.g. `error("bad argument")` from within a C-closure) needs to raise a Luau-level error, Potassium calls the HOST Luau VM's own `luaL_error` / `luaD_throw` via the host's exported symbols — resolved by FNV-1a hash against RobloxPlayerBeta.dll's export table at runtime. Potassium's own `.rdata` contains zero Luau error vocabulary because nothing is emitted from Potassium's side; host does the diagnostics.

C++ exceptions inside Potassium (FUN_180092890 path) are reserved for C++ library internals (STL overflows, libcurl/mbedTLS/JSON errors). They never cross into Luau script-side error reporting.

## 7. 916 Luau-shape vtable entries (F33 — NOT UNC, class methods)

Found by XOR-C4 decoding `.rdata` + scanning for runs of 3+ consecutive 8-byte pointers landing in `.text`:

### 7.1 16 tables, 66 slots each (plus 70-slot base)

All match AstVisitor hierarchy (see `luau-compiler-and-ast.md` §4.1). Entries begin with `48 8B 01` (`mov rax, [rcx]`) — classic Luau C-fn prologue of dereferencing L.

| Table VA | Size | Deref/total | First entry | Last entry (ALL 16 share) |
|---|---|---|---|---|
| `0x01804829B0` | 70 | 60/70 | `0x0180182910` | `0x0180184740` |
| `0x0180481AA0` | 66 | 61/66 | `0x0180168830` | `0x018011D9C0` |
| `0x0180481CB8` | 66 | 62/66 | `0x0180162F50` | `0x018011D9C0` |
| `0x0180481F20` | 66 | 60/66 | `0x01801828C0` | `0x018011D9C0` |
| (11 more similar) | 66 | ~60/66 | (various) | `0x018011D9C0` |

**Total: 916 deref-prolog entries across 16 vtables.** All 15 derived tables share last slot `0x018011D9C0` (fallback / null-method handler: `mov al, 1; ret` + alt `mov eax, -1; ret`).

### 7.2 These are NOT UNC — they are Roblox Instance class vtables

Install shape (not `lua_pushcclosure`): 3-instruction setter at `.text` site, e.g.:
```asm
0x180162ee0:
    lea rax, [rip+0x31edd1]   ; = 0x180481CB8 (base table)
    mov [rcx], rax             ; store table ptr as object's vtable
    ret
```

Classic C++ vtable install baked into Instance constructors — one dedicated setter per Instance subclass. Phase-C corollary: **Instance class vtables (916 methods) are OUT OF SCOPE for a sUNC clone** — they wrap Roblox C++ Instance methods, require host Roblox type-info the clone can't reproduce without reverse-engineering every RobloxPlayerBeta Instance class.

### 7.3 6 library-style tables (41 total entries)

| Table VA | Size | lib% | Guess |
|---|---|---|---|
| `0x01803F78D0` | 8 | 7/8 | string/math stdlib minor |
| `0x0180484680` | 8 | 6/8 | " " |
| `0x0180485920` | 8 | 6/8 | " " |
| `0x018047FB70` | 6 | 4/6 | utility pack |
| `0x0180483F30` | 6 | 4/6 | " " |
| `0x0180421EF8` | 5 | 5/5 | " " |

Too few for full sUNC coverage (~85 primitives). sUNC surface sits elsewhere — see `unc-dispatch-and-vocabulary.md`.

## 8. Luau version pin — Roblox-internal fork ~0.670-0.700 (F246)

### 8.1 Correction to F154 class-count

F154 claimed 84 plain-RTTI Luau classes. **F246 bytewise re-counted the RTTI region at raw file `0x4DEB00..0x4E8200`:**

- Plain `@Luau@@` RTTI records: **1** (`.?AVParseError@Luau@@` only)
- Caesar+5-encoded `@Qzfz@@` RTTI records: **70**
- **Total Luau RTTI records: 71** (not 84)

F154 overcounted by regexing across fragments including BytecodeBuilder-emitted debug-name strings (not the AV/AU pattern). F246 authoritative: 71 RTTI classes.

Byte-cite at raw `0x4E8234`:
```
2E 3F 41 56 47 64 79 6A 68 74 69 6A 4A 73 68 74 69 6A 77 40 51 7A 66 7A 40 40
.  ?  A  V  G  d  y  j  h  t  i  j  J  s  h  t  i  j  w  @  Q  z  f  z  @  @
```
Caesar-decoded: `.?AVBytecodeEncoder@Luau@@`.

### 8.2 Version markers present (floor pinpoint)

| Marker | Required version |
|---|---|
| `AstExprInterpString` | ≥ 0.582 |
| `AstStatCompoundAssign` | ≥ 0.549 |
| `AstGenericType` / `AstGenericTypePack` | ≥ 0.606 |
| `AstAttr` | ≥ 0.620 |
| `AstStatTypeFunction` | ≥ 0.627 |
| `AstTypeOptional` | ≥ 0.643 |
| `AstStatDeclareExternType` (rename from `AstStatDeclareClass`) | ≥ 0.651 |
| `AstTypeGroup` | ≥ 0.651 |
| `AstExprGroup` | ≥ 0.670 |

### 8.3 Markers ABSENT (upper-bound signals)

| Marker | Conclusion |
|---|---|
| `AstGroupedType` | — (not in binary) |
| `AstStatForeachLoop` | — (not in binary) |
| `AstExprDoBlock` | — (not in binary) |

### 8.4 Roblox-fork-only markers (not upstream)

| Marker | Means |
|---|---|
| `AstExprInstantiate` | type-solver-v2, Roblox-internal |
| `AstExprConstantInteger` | AOT integer branch, Roblox-internal |
| `AstStatDeclareGlobal` | Roblox-internal only |

### 8.5 Verdict
**Luau version: Roblox-internal fork around 0.670-0.700, patched with type-solver-v2 (`AstExprInstantiate`) + AOT integer support (`AstExprConstantInteger`).** No literal semver string is embedded — the fork tracks Roblox internal, not a public tag. `luau-compiler-and-ast.md` §5 pins the band 0.700-0.760 matching host build 0.748; F246's more conservative floor is 0.670.

**Second Potassium.dll copy exists** at `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\bin\Potassium.dll` (10,582,016 B, SHA256 `2F7E7A1CA9642AAB…` — DIFFERENT build). Not walked; follow-up fork should bisect the two builds.

## 9. cb-install ABI reconciliation (F253 + F282)

### 9.1 F253 wrongly used `include/Struct.hpp` as ABI ground-truth

F253 walked branch-B at `0x18034C3B0`. Byte evidence:

```asm
0x18034C3B0: 48 C7 87 B0 06 00 00  44 00 00 00    mov qword [rdi+0x6B0], 0x44
0x18034C3BB: 48 8B 44 24 40                       mov rax, [rsp+0x40]
0x18034C3C0: 48 89 87 B8 06 00 00                 mov [rdi+0x6B8], rax   (userthread-shape)
0x18034C3C7: 48 89 9F A8 06 00 00                 mov [rdi+0x6A8], rbx   (interrupt-shape, non-NULL)
0x18034C3CE: 33 C0                                xor eax, eax
0x18034C3D0: 8B D8                                mov ebx, eax
0x18034C3D2: E9 E1 F9 FF FF                       jmp 0x18034BDB8
0x18034C3D7: 41 C7 44 24 14  19 00 00 00          mov dword [r12+0x14], 0x19   ← CURLE_FTP_WEIRD_SERVER_REPLY
0x18034C3E0: 45 8B F0                             mov r14d, r8d
0x18034C3E3: 49 C7 87 C0 06 00 00  00 00 00 00    mov qword [r15+0x6C0], 0
0x18034C3EE: 48 8B 86 90 01 00 00                 mov rax, [rsi+0x190]
```

Smoking-gun: 4 instructions after the install sequence, `0x19` = 25 = `CURLE_FTP_WEIRD_SERVER_REPLY` (libcurl `enum CURLcode`). `r12+0x14` is `Curl_easy::errorcode` field. This is **libcurl FTP protocol-state init**, not Luau.

F253 then went too far — claimed `cb` struct sits at `gS+0x638` with Struct.hpp's upstream layout, ending at `gS+0x6A8`. Under that reading, `gS+0x6F8` would land inside `ecb` (lua_ExecutionCallbacks), not `cb`.

### 9.2 F282 corrected the ABI model

**F282 verdict: `CORVUS_CB_PRERESUME_OFF = 0x6F8` in runtime.cpp:124 is CORRECT for target build `2c6fd5e09aaf4cfa-0.748`.**

Struct.hpp documents upstream Luau 0.670 layout with `cb @ gS+0x638`. Roblox 0.747+ has `cb @ gS+0x6A0` — **Δ+0x68 base shift from upstream**, confirmed by triple-witness live RE on sister build 0.7461267 (loads `[rax+0x6A8]` in 3 distinct VAs: `0x26792C6 / 0x267936E / 0x26792EF`).

Reconciliation table (0.747/0.748 target):

| Slot | Upstream `cb+off` | Roblox 0.747+ (gS-rel) | Struct.hpp says | Who wins |
|---|---|---|---|---|
| userdata | `cb+0x00` | `gS+0x6A0` | `gS+0x638` | runtime.cpp (live witness) |
| interrupt | `cb+0x08` | **`gS+0x6A8`** | `gS+0x6A0` | runtime.cpp (triple-witness) |
| panic | `cb+0x10` | `gS+0x6B0` | `gS+0x648` | runtime.cpp |
| userthread | `cb+0x18` | **`gS+0x6B8`** | `gS+0x650` | runtime.cpp (Real RE confirms +0x6B8) |
| useratom | `cb+0x20` | `gS+0x6C0` | `gS+0x658` | runtime.cpp |
| userfinalizer | `cb+0x28` | `gS+0x6C8` | `gS+0x660` | runtime.cpp |
| debugbreak | `cb+0x30` | `gS+0x6D0` | `gS+0x668` | runtime.cpp |
| debugstep | `cb+0x38` | `gS+0x6D8` | `gS+0x670` | runtime.cpp |
| debuginterrupt | `cb+0x40` | `gS+0x6E0` | `gS+0x678` | runtime.cpp |
| debugprotectederror | `cb+0x48` | `gS+0x6E8` | `gS+0x680` | runtime.cpp |
| onallocate | `cb+0x50` | `gS+0x6F0` | `gS+0x688` | runtime.cpp |
| **preresume** | `cb+0x58` | **`gS+0x6F8`** | `gS+0x690` | runtime.cpp (0.7461267 corroborates) |
| postresume | `cb+0x60` | `gS+0x700` | `gS+0x698` | runtime.cpp |
| onfree | `cb+0x68` | `gS+0x708` | `gS+0x6A0` | runtime.cpp |

Struct.hpp's sizeof static_assert survives because it's a sum — moving fields around while keeping size constant passes compilation. Live RE on the actual process is the only arbiter. The ptrenckey ring (if still present post-shift) now sits somewhere between `0x638` and `0x6A0` (upstream cb's old position).

### 9.3 Plan §1 refutation — amended

**The offsets `0x6F8 / 0x6B8 / 0x6A8` ARE cb-struct offsets on 0.747+** — those are the right offsets to write to for cb-install on our target build.

**But the three specific VAs in Potassium.dll** (`0x1803423D0` / `0x18034C2DF` / `0x18034C2E6`) write to those offsets into a `Curl_easy` protocol-state struct, NOT Luau global_State. Per F21/F31/F140/F141/F142/F145/F153/F195/F224/F253/F257 — the handler context is libcurl SMTP/mbedTLS, and the base register (rdi/r12/rbp) resolves to a curl struct pointer.

Potassium's actual cb-install site is unresolved at rest. See `callback-slots-and-hooks.md` §3 for the F141/F142 counter-evidence (3 real Luau userthread install triangles) and §5 for the Phase-C consensus (do not byte-copy these VAs regardless).

## 10. Phase-C implications

### 10.1 Cannot byte-mimic Potassium's Luau-API call sites

Potassium doesn't name `lua_*` by string, hash, or FNV. Our clone cannot replicate what isn't there. Instead:

- **If clone needs Luau-API calls from C-side**: resolve via FNV-1a 32 hash of host RobloxPlayerBeta.dll exports (same seed `0x811C9DC5`, same prime `0x01000193` Potassium uses for Windows UCRT). Loader does the resolution before DllMain; runtime.dll IAT gets host-resolved addrs. No clone-side string literals.
- **Direct struct touch wherever possible**: `Table::metatable` at offset 0, `Udata::metatable` at offset 0x18, `Table::readonly` flag at offset 0x8 lo-byte for 0.748 — read/write via known offsets without any C-API call.

### 10.2 TValue tag writes use 4-byte `C7` form, not byte `C6`

21 confirmed sites; byte-form `C6 /r 08 imm8` has 0 hits. Match Potassium's shape: `mov dword [reg+0xC], tag_imm`. Keep `LUA_EXTRA_SIZE=1` so TValue stays 16 B with tt at +0xC.

### 10.3 Per-type push-helper cluster, not monolithic dispatcher

`0x18019a050..18019a705` is a 5-proc Luau-type push-helper family. If Phase-C exposes a UNC surface, build a similar per-type helper cluster (one function per Luau type, ~30-50 B each) rather than one monolithic `pushvalue` dispatcher. Matches Potassium stylistically.

### 10.4 No Luau error vocabulary in `.rdata`

Our clone must emit **zero** Luau-error strings (`pcall`, `xpcall`, `error`, `luaL_error`, `luaD_throw`). Delegate all Luau-level diagnostics to host VM via its export table (FNV-1a).

### 10.5 C++ exceptions reserved for STL/libcurl paths

Match Potassium's split: C++ exceptions for internal library errors, Luau errors delegated to host. Our CRT exception-throw IAT must be XOR-C4'd by the same post-link pass that encodes the rest of `.rdata`.

### 10.6 54 CFunction bodies as sUNC floor

Clone needs to reimplement ~54 lua_CFunctions to match Potassium's coverage. Zero direct IAT in bodies; route all Luau-API calls through our `corvus_hash_resolver` (retained post-pivot `13c5e84`).

### 10.7 ABI pin (runtime.cpp constants)

`CORVUS_CB_INTERRUPT_OFF = 0x6A8`, `CORVUS_CB_USERTHREAD_OFF = 0x6B8`, `CORVUS_CB_PRERESUME_OFF = 0x6F8` are correct for build 0.747+. Pre-arm verification pending (Nov-14 action item 5): write `0xDEADBEEF` sentinel into each cb slot, walk one safepoint, confirm host invocation. If 0.748 shifted again (another Δ), runtime.cpp's hardcoded constants break — read-only verification of host cb-slot bytes once at startup resolves this.

### 10.8 Update Struct.hpp (housekeeping)

`include/Struct.hpp` embeds upstream Luau 0.670 layout verbatim with `cb @ gS+0x638`. Either shift cb to `0x6A0` and move ptrenckey/rngstate/cageud/ecb forward accordingly, or mark cb-section as "see runtime.cpp:107-129 for Roblox 0.747+ override". Without this update, future F-forks will keep hitting the same F253 confusion.

## 11. Cross-references

- `callback-slots-and-hooks.md` — cb-install site walk + outer P struct map. F141/F142 confirm 3 Luau userthread install triangles; F253/F282 reconcile the ABI. Consensus: do not byte-copy Plan §1 VAs.
- `luau-compiler-and-ast.md` — compiler frontend, 71 (not 84) RTTI Luau classes, version pin 0.670-0.760.
- `unc-dispatch-and-vocabulary.md` — sUNC surface residence (NOT in 16 class vtables, NOT in library-style tables, not in readable FNV hashes). To be written.

## 12. Source files (archived in `_sources/`)

- F15 Luau bytecode constants + VM fingerprints (14 KB)
- F31 lua_pcall / Luau API call sites hash-resolved (10 KB)
- F32 lua_resume / lua_newthread call-site catalog (13 KB)
- F33 pushcclosure / register-C-fn sites (15 KB)
- F34 UNC C-function bodies catalog (13 KB)
- F34-candidates.tsv — 54-row sidecar (va | size | nresults | has_call | head_hex)
- F35 luaL_openlibs / luaopen_* sites (7 KB)
- F36 lua_getglobal / lua_setglobal + globals (15 KB)
- F37 TValue type-tag immediate writes (7 KB)
- F38 metatable ops (NEGATIVE) (11 KB)
- F39 luaL_error / luaD_throw / xpcall paths (11 KB)
- F246 Luau version pinpoint walk (6 KB)
- F253 cb-install branch-B non-NULL interrupt walk (7 KB)
- F282 Luau 0.748 ABI reconciliation (9 KB)
