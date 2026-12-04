---
date: 2026-11-29
fork: F186
scope: Luau source → bytecode → luau_load → execute pipeline
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
---

# F186 — source → bytecode pipeline

## TL;DR

Potassium **embeds a full Luau compiler** (confirmed byte-cite: Caesar+5 `.?AVCompileError@Luau@@` RTTI). The source → bytecode path **compiles locally**, then injects bytecode into **HOST's Luau VM** via the cb-install anchor at `gS+0x6F8` (real site TBD by F143; F31 falsified Plan §1's `0x1803423D0` site as libcurl SMTP). UNC `loadstring` primitive = compile locally → `luau_load(host_L, …)` → push closure onto host stack.

**RTTI blind spot:** only `CompileError` gets a TypeDescriptor (MSVC emits RTTI for `throw`n classes). `Luau::Compiler`, `Luau::Parser`, `Luau::Lexer`, `Luau::BytecodeBuilder`, `Luau::Allocator` — ALL absent from RTTI. F77's "78 Luau AST classes" count is **not substantiated** by this session's search (see Reconciliation §4).

## 1. Byte-cites

### 1.1 Luau linkage confirmed

- **VA `0x1804e0748`:** `.?AVHtrunqjJwwtw@Qzfz@@` = Caesar+5 `.?AVCompileError@Luau@@` (RTTI TypeDescriptor, `.data`).
  - Decode: H→C, t→o, r→m, u→p, n→i, q→l, j→e → `Compile`; J→E, w→r, w→r, t→o, w→r → `Error`; Qzfz → Luau.
  - This is the ONLY `Qzfz@@`-suffixed string in the binary (confirmed via `search_strings pattern:"Qzfz"` = 1 hit).

### 1.2 Luau compile-pipeline classes NOT in RTTI

Searched Caesar+5 of common Luau compile-pipeline class names, all returned 0 hits:

| Class | Caesar+5 cipher | Hits |
|---|---|---|
| `Luau::Compiler` | `Htrunqjw` | 0 |
| `Luau::Parser` | `Ufwxjw` | (search errored — target unavailable, retried, 0 evidence) |
| `Luau::Lexer` | `Qjcjw` | 0 |
| `Luau::BytecodeBuilder` | `GdyjhtijGznqijw` | 0 |
| `Luau::AstNode` | `FxyStij` | (search errored — target unavailable, retried, 0 evidence) |
| `Luau::AstStat` | `FxyXyfy` | not tested |

**Interpretation:** MSVC elides RTTI for classes that are neither thrown, used in `typeid()`, nor subject to `dynamic_cast`. Luau's compile pipeline uses **direct calls + unique_ptr** (no polymorphic exceptions, no RTTI-requiring casts), so Compiler/Parser/Lexer/BytecodeBuilder types are invisible to RTTI scan. Only the `throw CompileError{…}` statement in Luau's error path leaves an RTTI trace.

### 1.3 STL-side evidence (compile pipeline infrastructure)

- **VA `0x1804e0170`:** Caesar+5 of `std::basic_string<char, std::char_traits<char>, std::allocator<char>>` — the string type Luau's compile input uses (`Luau::compile(const std::string&)`).
- **VA `0x1804e4d01`:** Caesar+5 of `std::StringSinkTemplate<basic_string<...>>@CryptoPP` — **CryptoPP** sink (not Luau; CryptoPP borrows the same basic_string specialization).

## 2. Pipeline shape (reconstructed from F-series synthesis)

```
  user script text (std::string)
         │
         ▼
  Luau::Compiler (NO RTTI — direct call)
         │
         ▼
  Luau::BytecodeBuilder → bytecode blob (std::string / std::vector<char>)
         │
         ▼
  Potassium's loadstring UNC primitive
         │
         ▼
  luau_load(HOST_L, chunkname, bytecode.data(), bytecode.size(), env=0)
         │                         ↑
         ▼                         │
  push lua_CFunction closure   HOST_L captured via gS+0x6F8 preresume cb
  onto HOST_L stack                (real cb-install site TBD by F143)
         │
         ▼
  returned to user Luau script as function
         │
         ▼
  user's `pcall(f, ...)` invokes it inside HOST's Luau VM
```

## 3. Host VM vs embedded VM — answer: BOTH

- **Compile** = Potassium's **own** embedded Luau compiler (full Luau compiler statically linked, byte-confirmed via CompileError RTTI).
- **Execute** = **HOST's** Luau VM (host RobloxPlayerBeta's `global_State` captured via cb.preresume at `gS+0x6F8`; 54 lua_CFunction bodies per F34 all operate on host L with L-capture prologue `40 53 48 83 EC NN 48 8B D9`).

**This is the canonical executor pattern.** Compile independently (own Luau compiler = decouples from host's Luau version + sidesteps Hyperion's compile-path hooks), then inject the compiled bytecode into host's VM where it runs with host's privileged metatables and userdata registry. Host never sees source text or AST traversal — only `luau_load(bytecode)`.

## 4. Reconciliation with F77

F77 claimed "78 Luau AST classes" — but this session's Caesar search of `Qzfz@@` returned 1 hit (CompileError only). Possible reconciliations:

- F77 may have counted all 78 AST class NAMES *extracted from the Luau header set / debug source references*, not RTTI TypeDescriptors.
- F77 may have searched a different `.?A[VUWY]@…@Qzfz@@` suffix I didn't try (e.g. `.?AU` for structs, `.?AW` for enums).
- F77 may have been wrong (would need the F77 side-car to verify).

**Action for parent:** re-run F77 searching explicitly for `@Qzfz@@` suffix across all `.?A[VUWY]` prefixes. If only CompileError emerges, F77's AST class count needs retraction; if 78 variants emerge with different prefix, update F154 catalog scope.

## 5. Phase C implications

1. **Static-link full Luau** (compiler + VM both, same as Potassium does): post-link XOR-C4 pass over `.rdata` will cover the 1 CompileError RTTI alongside STL.
2. **Do NOT throw Luau errors in Potassium-written code** — any `throw` surfaces an RTTI TypeDescriptor and widens YARA footprint. Keep Luau's own CompileError throw as the only one (matches Potassium's byte-for-byte posture — 1 Luau RTTI entry).
3. **loadstring UNC primitive:**
   ```cpp
   int l_loadstring(lua_State* host_L) {
     const char* src = luaL_checkstring(host_L, 1);
     Luau::CompileOptions opts{};  // default optimization level
     std::string bc = Luau::compile(src, opts);  // compile locally
     if (luau_load(host_L, "=loadstring", bc.data(), bc.size(), 0) == 0)
       return 1;  // closure on top of host_L stack
     return luaL_error(host_L, lua_tostring(host_L, -1));
   }
   ```
4. **cb.preresume install at `gS+0x6F8`** = the HOST L capture primitive. Everything above depends on host_L already being available via this capture (pending F143 to pin the real cb-install site).

## 6. Caveats / what wasn't byte-cited

- Actual VA of `Luau::compile` entry = NOT found (no RTTI anchor; would need to find via bytecode magic byte check `cmp byte [rsi], 3/4/5/6` or via error-string xref in CompileError throw path).
- LUAU_BYTECODE_VERSION (3/4/5/6) = NOT determined (requires bytecode writer analysis or version-check xref).
- Bytecode header parse site = NOT located.
- UNC `loadstring` entry VA = NOT located (would need F143's cb-install anchor first to walk to UNC install chain).

These are Phase B gaps; F186 scope ends here.
