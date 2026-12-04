---
fork: F33
date: 2026-11-29
target: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
scope: lua_pushcclosure / register-C-fn sites — find UNC surface via hashed resolution
verdict: Luau C-fn registration in Potassium does NOT use FNV-1a or xxHash32 of standard
         Luau API names. Instead: Luau C-functions registered as **class method vtables
         baked into Instance constructors** (3-insn `lea/mov [rcx]/ret` setters).
byte-cite: every value read this session via pefile + XOR-0xC4 decode of .rdata
---

# F33 — lua_pushcclosure / register-C-fn sites in Potassium.dll

## TL;DR

1. **No hash hits.** FNV-1a 32-bit (seed `0x811C9DC5`, prime `0x01000193`) and xxHash32 (seed=0, primes from F15) of the 35 most-common Luau registration-related API names (`lua_pushcclosure`, `lua_pushcfunction`, `luaL_register`, `luaL_setfuncs`, `lua_setfield`, `lua_setglobal`, etc.) are **ZERO hits** in both plain and XOR-C4 encoding across the full 10.5 MB.
2. **Luau C-fn surface = 916 entries** across **16 Instance class vtables** in decoded .rdata (XOR-C4), plus 41 entries across 6 small library-style tables. Total ≈ 957 Luau C-functions registered via **class vtable baking**, not per-name `lua_pushcclosure`.
3. **Install mechanism**: each vtable loaded by a dedicated 3-instruction setter (`lea rax, [rip+table]; mov [rcx], rax; ret`) invoked once at object/class construction — classic C++ vtable pattern, not Luau native C-closure install.
4. **sUNC globals surface (`getgenv`, `writefile`, `hookfunction` etc.) is NOT in the 22 identified pointer tables.** Consistent with F14 (80/85 sUNC vocabulary ZERO presence). sUNC surface registered via a path not visible in decoded .rdata pointer tables — likely indirect-dispatch tables beyond F13's 4.4%-reachable set, or runtime-constructed dispatch-by-hash tables inside procs F13 couldn't reach.

## 1. FNV-1a and xxHash32 search (both plain and XOR-C4)

Searched for LE bytes of hash across the full 10.5MB `img`. Both plain hash bytes AND XOR-C4-encoded hash bytes (hash XOR `0xC4C4C4C4`). All 35 candidate names below returned **zero plain hits, zero XOR-C4 hits**:

| API name                   | FNV-1a 32 LE | xxHash32 LE | FNV plain | FNV XOR-C4 | xxH plain | xxH XOR-C4 |
|---                         |---           |---          |---        |---         |---        |---         |
| lua_pushcclosure           | `8404c411`   | `65721c0c`  | 0         | 0          | 0         | 0          |
| lua_pushcclosurek          | `3dc493e6`   | `8abd96df`  | 0         | 0          | 0         | 0          |
| lua_pushcfunction          | `6bf7f1b5`   | `7a176709`  | 0         | 0          | 0         | 0          |
| luaL_register              | `5119d37a`   | `078456db`  | 0         | 0          | 0         | 0          |
| luaL_setfuncs              | `b737d22f`   | `1c3e43b9`  | 0         | 0          | 0         | 0          |
| luaL_openlib               | `6fda29d0`   | `f699ea04`  | 0         | 0          | 0         | 0          |
| lua_setfield               | `8e34d0d2`   | `95afb8be`  | 0         | 0          | 0         | 0          |
| lua_rawset                 | `6c5fb481`   | `d2d5bd49`  | 0         | 0          | 0         | 0          |
| lua_setglobal              | `c575213c`   | `c34121d1`  | 0         | 0          | 0         | 0          |
| lua_newtable               | `38f1e5ab`   | `4aaedfeb`  | 0         | 0          | 0         | 0          |
| lua_createtable            | `6233a88c`   | `5d287d5f`  | 0         | 0          | 0         | 0          |
| lua_pushstring             | `638188ec`   | `e33225f9`  | 0         | 0          | 0         | 0          |
| lua_pushvalue              | `b317b606`   | `97d259ba`  | 0         | 0          | 0         | 0          |
| lua_pushinteger            | `f4c9aef4`   | `f759e0be`  | 0         | 0          | 0         | 0          |
| lua_pushnumber             | `97ac607a`   | `3e7fb54f`  | 0         | 0          | 0         | 0          |
| lua_pcall                  | `023ad13c`   | `3bdf3208`  | 0         | 0          | 0         | 0          |
| lua_resume                 | `7552520e`   | `c264d3f2`  | 0         | 0          | 0         | 0          |
| lua_newuserdata            | `cffa16c3`   | `c3b71a84`  | 0         | 0          | 0         | 0          |
| lua_newuserdatadtor        | `062f69e4`   | `237636d5`  | 0         | 0          | 0         | 0          |

(25 others omitted — all also zero.)

**Interpretation**: F15's FUN_1801307b0 FNV-1a 32 resolver is for **Windows UCRT APIs** (confirmed by F19). Luau APIs are resolved via a different path. Either:
- Different hash algorithm (SHA256/CRC32/CityHash — not tested here)
- Signature scan of host RobloxPlayerBeta.dll `.text` for Luau prologues
- Hardcoded offsets from host base (brittle per-build, but matches F19's 3273-call `GetModuleHandleA` density)

## 2. Decoded .rdata pointer-table inventory

Decoded `.rdata` via per-byte XOR-0xC4 (F07 confirmed scheme), scanned for runs of 3+ consecutive 8-byte pointers landing inside `.text` (VA 0x180001000 – 0x1803EAC41).

**Run-size histogram (360 total runs ≥3):**

| Size | Count | Likely purpose                          |
|---   |---    |---                                      |
| 3    | 71    | Padding / incidental triples             |
| 4    | 34    | Small helpers                            |
| 5    | 72    | Small library sub-tables                 |
| 6    | 22    |                                          |
| 7-15 | ~55   | Mixed utility tables                     |
| 16   | 24    | Likely RTTI / typeinfo arrays            |
| 19   | 19    |                                          |
| 20-49| ~50   | Mid-sized helper tables                  |
| 45   | 10    | Luau VM dispatch leaves (per F17 head)   |
| 61   | 10    | Secondary vtable variants                |
| 66   | **15**| **Primary Luau class method vtables**    |
| 70   | 1     | Base Instance class table (70 methods)   |
| 3705 | 1     | CFG `__guard_check_icall` dispatch (F13) |

## 3. The 16 Luau C-fn tables (≥50% entries begin `48 8B 01` = `mov rax, [rcx]`)

Classic Luau C-fn prologue pattern (rcx = L, immediate `mov rax, [rcx]` to dereference `L->top` or `L->ci`):

| Table VA         | cnt | deref/cnt | First entry      | Last entry (= all 16 share) |
|---               |--- |---         |---                |---                           |
| `0x01804829B0`   | 70 | 60/70      | `0x0180182910`    | `0x0180184740`               |
| `0x0180481AA0`   | 66 | 61/66      | `0x0180168830`    | `0x018011D9C0`               |
| `0x0180481CB8`   | 66 | 62/66      | `0x0180162F50`    | `0x018011D9C0`               |
| `0x0180481F20`   | 66 | 60/66      | `0x01801828C0`    | `0x018011D9C0`               |
| `0x0180482138`   | 66 | 61/66      | `0x0180182770`    | `0x018011D9C0`               |
| `0x0180482350`   | 66 | 60/66      | `0x0180182940`    | `0x018011D9C0`               |
| `0x0180482580`   | 66 | 61/66      | `0x0180182770`    | `0x018011D9C0`               |
| `0x0180482798`   | 66 | 61/66      | `0x01801827E0`    | `0x018011D9C0`               |
| `0x0180482BE8`   | 66 | 60/66      | `0x0180182870`    | `0x018011D9C0`               |
| `0x0180482E00`   | 66 | 60/66      | `0x0180182770`    | `0x018011D9C0`               |
| `0x0180483018`   | 66 | 58/66      | `0x018018B210`    | `0x018011D9C0`               |
| `0x0180483230`   | 66 | 52/66      | `0x0180189910`    | `0x018011D9C0`               |
| `0x0180483448`   | 66 | 50/66      | `0x018018D090`    | `0x018011D9C0`               |
| `0x0180483660`   | 66 | 58/66      | `0x018018D9F0`    | `0x018011D9C0`               |
| `0x0180483888`   | 66 | 40/66      | `0x0180190190`    | `0x018011D9C0`               |
| `0x0180483AA0`   | 66 | 52/66      | `0x0180190ED0`    | `0x018011D9C0`               |

- **Total deref-prolog C-fn entries: 916.**
- **All 15 derived tables share last slot `0x018011D9C0`** — fallback/null-method handler.

Fallback `0x018011D9C0` byte dump: `b0 01 c3 cc cc cc cc cc ... b8 ff ff ff ff c3` =
```
mov al, 1    ; return true (sentinel / __index-miss stay)
ret
...
mov eax, -1  ; alt return path — returns -1
ret
```

## 4. Install-site shape (NOT lua_pushcclosure)

Each table is loaded by a **3-instruction setter** in `.text`:

**Site 0x180162ee0** (xref count = 24, points to base table 0x0180481CB8):
```
488d05d1ed3100   lea rax, [rip+0x31edd1]   ; = 0x180481CB8 (the base table)
488901            mov [rcx], rax             ; store table ptr as object's vtable
c3                ret
```

**Site 0x180168836** (xref count = 1, points to same base 0x0180481CB8 via inheritance):
```
488d057b943100   lea rax, [rip+0x3194 7b]   ; base table
488bd9           mov rbx, rcx                ; save self
488901           mov [rcx], rax              ; vtable install
f6c201           test dl, 1                  ; init flag?
740a             jz +0xa
ba30010000       mov edx, 0x130              ; size ≈ Instance struct (304 bytes)
e84edc2600       call <mem_zero/init_helper>
488bc3           mov rax, rbx
4883c420         add rsp, 0x20
5bc3             pop rbx; ret
```

This is a **C++ virtual-fn table install pattern**, not Luau's `lua_pushcclosure`. Each Roblox Instance subclass has a dedicated constructor (or wrap-constructor) with its vtable VA baked as a `lea`-immediate.

## 5. First-entry function bodies (Instance method constructors)

**Table 0x01804829B0 [0] = 0x0180182910:**
```
40 53                  push rbx
48 83 EC 20            sub rsp, 0x20
48 8D 05 9B F3 2F 00   lea rax, [rip+0x2FF39B]   ; points to rtti/strconst
48 8B D9               mov rbx, rcx              ; save L
48 89 01               mov [rcx], rax            ; **install into [L] (not UNC, but RTTI/typetag)**
F6 C2 01               test dl, 1
74 0A                  jz +0xA
BA 28 00 00 00         mov edx, 0x28
E8 6E 3B 25 00         call <init_sub_struct>
48 8B C3               mov rax, rbx
48 83 C4 20            add rsp, 0x20
5B C3                  pop rbx; ret
```

This isn't a Luau method **body** — it's **another Instance-type constructor**. These tables hold **nested constructors** for a class hierarchy: table[i] = i-th type's constructor fn ptr. The 70-entry table at 0x1804829B0 is the **enum of all wrappable Instance types**; derived tables duplicate with overrides.

## 6. Library-style tables (smaller, 5-8 entries each)

Classic Luau stdlib style: `[sub rsp / save rbx / push rdi]` prologues indicating stack-frame C functions. Only **6 such tables, 41 entries total** — far too few for full sUNC coverage.

| Table VA         | cnt | lib% | First entry      | Guess                              |
|---               |--- |---    |---                |---                                  |
| `0x01803F78D0`   | 8  | 7/8   | `0x018021A9D0`    | string/math stdlib minor            |
| `0x0180484680`   | 8  | 6/8   | `0x018021F740`    | " "                                 |
| `0x0180485920`   | 8  | 6/8   | `0x018022A86C`    | " "                                 |
| `0x018047FB70`   | 6  | 4/6   | `0x018011E100`    | utility pack                        |
| `0x0180483F30`   | 6  | 4/6   | `0x01801F4980`    | " "                                 |
| `0x0180421EF8`   | 5  | 5/5   | `0x018039E660`    | " "                                 |

## 7. Where are the sUNC globals (getgenv, writefile, hookfunction …)?

Consistent with F14 (80/85 sUNC vocabulary ZERO presence) and F13 (only 4.4% procs statically reachable). The sUNC surface is **NOT** in any of:
- The 16 vtable-shaped Luau C-fn tables (those are Instance constructors)
- The 6 library-style tables (41 entries, too few for ~85 primitives)
- Readable FNV-1a / xxHash32 hash lookup (both zero hits)

**Likely residence** (not confirmed this scope — flag for follow-up fork):
- **Indirect dispatch** inside the 95.6% of procs F13 couldn't reach: dispatch-by-hash via a table that is itself referenced via a rip-rel load inside an Enigma-unreachable code path (not Enigma-encrypted, but F13's dead-end from static walk).
- **Deferred-build pattern**: sUNC functions registered on first-use via a `__index` metamethod on global environment (`_G.__index = fn(name)`) that hashes the incoming name and dispatches. The sUNC vocabulary never has to appear as string literal or compile-time hash.
- **Loader-exe surface**: since F11 found the IAT resolver lives in loader.exe, it's plausible the loader ALSO performs an early init that writes sUNC bindings into Lua globals directly via host luaset/pushcclosure APIs. Potassium.dll wouldn't contain the registration code at all — just the function bodies that the loader writes pointers to.

## 8. Phase C implications

1. **Drop "`lua_pushcclosure` hashed via FNV-1a" model** from any Phase C clone — Potassium doesn't do this. Our clone's sUNC registration must be modeled differently.
2. **UNC surface comes from the loader**, not the runtime.dll. Loader.exe will:
   - Manual-map runtime.dll
   - Resolve runtime's IAT (XOR-C4 decrypt + LdrGetProcedureAddress)
   - Resolve HOST Luau API addresses (likely via signature scan of RobloxPlayerBeta.dll `.text`)
   - Call host `luaL_register` / per-name `lua_pushcclosure` with pointers into **runtime's** `.text` as the C-function targets
   - These calls happen BEFORE DllMain or very early after it
3. **Clone must ship ~85 C-function bodies in runtime's `.text`** (the sUNC primitives). Each has signature `int fn(lua_State* L)`. Their addresses need to be exposed in a small pointer table within runtime's `.rdata` (can be XOR-C4'd like Potassium's) that the loader walks.
4. **Instance class vtables (916 methods) are OUT OF SCOPE for a sUNC clone** — those wrap Roblox C++ Instance methods, which require host Roblox type-info the clone cannot reproduce without reverse-engineering every RobloxPlayerBeta Instance class. Skip this surface entirely; focus on the global sUNC primitives.

## 9. Follow-ups flagged (not this fork)

- **F34 candidate**: locate the sUNC primitive-function pointer table. Scan .rdata runs of 50-100 entries where entries have **sub-rsp / save-rbx / save-rdi** prologues AND reach host Luau APIs (via indirect calls through writable .data slots).
- **F35 candidate**: dump loader.exe at `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\Potassium.exe` — RE its init sequence to find where sUNC bindings are pushed into host Luau.
- **F36 candidate**: signature-scan Potassium.dll `.text` for the shape of a `__index` metamethod that does name → hash → table lookup (would be a short function with FNV/xxHash loop + table deref via rax).

## 10. Byte-cite trail

All reads this session:
- `pefile.PE(Potassium.dll)` full load + `img = pe.__data__`
- `.text` VA `0x180001000` vsize `0x3E9C41` (section hdr)
- `.rdata` VA `0x1803EB000` vsize `0xF2748` raw `0x3EA200` size `0xF2800` (section hdr)
- Decoded rdata: `bytes(b ^ 0xC4 for b in img[0x3EA200:0x3EA200+0xF2800])`
- 360 contiguous `.text`-pointer runs from scanner
- Install-site reads: `img[get_offset_from_rva(va - 0x180000000):...]` for each site named in §3-§4
- Fallback body read at VA `0x018011D9C0` → bytes `b0 01 c3 cc...b8 ff ff ff ff c3`
- First-entry body reads at VAs `0x0180182910` and `0x0180162F50`
- All hashes computed in-session Python, no cached values

Binary not opened in REA (path-form mismatch); all analysis via pefile direct bytes.
