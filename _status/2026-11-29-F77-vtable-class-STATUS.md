# F77 — vtable→class mapping via RTTI — STATUS: **DONE**

- [x] Read F16 vtable list (360 candidates, 309 COL-shaped)
- [x] Open Potassium.dll, read .rdata + .data via pefile
- [x] XOR-0xC4 decode .rdata in memory
- [x] For each vtable: walk `[vt-8]` XOR-C4 → COL (sig=1 64-bit, pSelf-verified) → TypeDescriptor @ ImageBase+pTD → name @ TD+0x10
- [x] Mixed-storage Caesar decode: detect plaintext MSVC markers (`@std@@`, `@Luau@@`, `@CryptoPP@@`, `basic_`, `_Func_`, …) → skip Caesar; else apply shift-back-5 letters-only after the `.?A[VUWY]` prefix
- [x] Deliverable: `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F77-vtable-class.md`

## Result

- 360 vtable-shaped runs, 309 COL-shaped (prev-QWORD → .rdata)
- **279 COL validated** (sig ∈ {0,1}, pSelf RVA self-match) — 30 failed validation = likely flat pointer tables not class vtables
- **198 distinct decoded class names** (197 obvious plaintext/English after decode + 1 short plaintext `StdRandomDeviceRNG`)

## Breakdown by library (distinct classes)

| library | count | examples |
|---|---:|---|
| Luau (AST + compiler) | 78 | `AstExprBinary`, `AstStatAssign`, `BytecodeBuilder@Luau`, `FunctionVisitor@Compiler@Luau`, `TypeMapVisitor@Luau` |
| CryptoPP | 86 | `SHA256` (stored `SHA701` digit-Caesar), `AES Rijndael`, `GCM_Final`, `RSAFunction`, `Base64Decoder` (stored `Base19`), `X509PublicKey` (stored `X054`) |
| MSVC STL / std | 22 | `_Func_impl_no_alloc`, `_Ref_count_resource`, `basic_filebuf`, `basic_stringbuf`, `collate`, `ctype`, `_Generic_error_category`, `_System_error_category` |
| IXWebSocket / network | 6 | `SelectInterrupt@ix`, `SelectInterruptEvent@ix`, `Socket@ix`, `SocketMbedTLS@ix` |
| other | 6 | `WrappedWebSocket`, `CExplorer`, `OnTeleport`, `ForceDefaultCursor`, `SetGameMenuOpen`, `MiscFuncs::HttpGet` (via lambda captures) |

## Decode scheme — Caesar discipline (byte-cited)

Encoding (compile-time) on PART of RTTI names: letter shift +5 mod 26 (A→F, B→G, …, V→A, …, Z→E).
Digits also shift +5 mod 10 (0→5, 1→6, …, 6→1, 9→4). So:
- `SHA256` → stored as `SHA701`
- `Base64Decoder` → stored as `Base19Decoder`
- `X509PublicKey` → stored as `X054PublicKey`
- `MD5` → stored as `MD0`
- `Weak1` → stored as `Weak6`

The `.?A[VUWY]` 4-byte RTTI prefix is NOT Caesar-shifted (my first pass incorrectly shifted it and had to be patched).

Mixed storage: some TDs are shipped plaintext (e.g. `_Generic_error_category`, `_Func_impl_no_alloc`), others Caesar-encoded. Heuristic: plaintext marker present → trust as-is; else decode. Validated by 197/198 clean library-attribution post-decode.

## Phase-C clone — what we must emit

1. All RTTI names in our shipped `.rdata` go through the **same Caesar+5 encoder** (letters-only + digits mod 10, leave `.?A[VUWY]` prefix plaintext). MSVC emits plaintext — we need a post-link pass that rewrites each `type_info::name` string in place.
2. The pass must be selective: our `_Func_impl_no_alloc` / `_Ref_count_resource` / `basic_*` / `_Generic_error_category` / `_System_error_category` names should be left PLAINTEXT to match Potassium's own mixed discipline. YARA keying on "all RTTI encoded" would mark us as more obfuscated than Potassium = worse posture.
3. After Caesar pass, the global .rdata XOR-0xC4 pass (F07/F16) wraps it all.
4. At load time, runtime decrypts XOR-0xC4; MSVC runtime uses type_info by hash of name bytes — the Caesar'd name is fine for RTTI dynamic_cast / typeid comparisons as long as it's byte-consistent across compilation units (which Potassium's post-link pass ensures by rewriting every .rdata TD identically).
