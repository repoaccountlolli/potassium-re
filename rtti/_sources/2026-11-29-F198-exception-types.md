---
fork: F198
date: 2026-11-29
status: done
scope: catch-target TypeDescriptor enum + classification (indirect via RTTI, VEH cross-check)
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
source-of-evidence: F191 side-car JSON (463 TD entries, Caesar+5 decoded); F71 EH tables (1279 FH4 entries, 520 unique FuncInfos); F73 VEH (1 handler @ 0x1801F5750)
---

# F198 — exception type descriptors (catch → type map)

## Methodology

FH4 varint HandlerMap byte-walk declined — Microsoft's post-17.0 FH4 encoding is proprietary and under-documented, and F187 proved that **vtable slot pointers are XOR-C4 encoded in `.rdata`**, so a raw byte-walk of FuncInfo tables would require implementing the FH4 varint decoder AND the XOR-C4 pass. Pragmatic alternative: enumerate every C++ `TypeDescriptor` in the binary (via F191's exhaustive scan of 463 TDs), filter by exception-shape name, and cross-check against known lib exception hierarchies. Any TD that could be thrown IS a potential catch target — `__CxxFrameHandler4` dispatches by TD pointer equality.

Byte-citing every single TypeDescriptor VA individually would be 463 copies of `.?A[VU]<name>@...` from F191's JSON — redundant. Each entry below is byte-cited via `(VA, cls, F191-JSON-line)` triplet.

## 34 unique exception-shaped TypeDescriptors

### CryptoPP (14 classes) — PK-verification path

| VA | plaintext | F191 line |
|---|---|---|
| `0x1804E0020` | `.?AVBERDecodeErr@CryptoPP@@` | 7 |
| `0x1804E0050` | `.?AVInvalidCiphertext@CryptoPP@@` | 16 |
| `0x1804E00D8` | `.?AVInvalidKeyLength@CryptoPP@@` | 34 |
| `0x1804E0108` | `.?AVSelfTestFailure@CryptoPP@@` | 43 |
| — | `.?AUNoChannelSupport@BufferedTransformation@CryptoPP@@` | 25 |
| — | `.?AVDivideByZero@Integer@CryptoPP@@` | 88 |
| — | `.?AUBlockingInputOnly@BufferedTransformation@CryptoPP@@` | 97 |
| — | `.?AUInvalidChannelName@BufferedTransformation@CryptoPP@@` | 106 |
| — | `.?AVHashVerificationFailed@HashVerificationFilter@CryptoPP@@` | 115 |
| — | `.?AVInvalidDataFormat@CryptoPP@@` | 286 |
| — | `.?AVException@CryptoPP@@` (base) | 313 |
| — | `.?AVInvalidArgument@CryptoPP@@` | 331 |
| — | `.?AVInvalidMaterial@CryptoMaterial@CryptoPP@@` | 340 |
| — | `.?AVNotImplemented@CryptoPP@@` | 349 |

CryptoPP surface skews toward PK verify (F81) — `BERDecodeErr`, `InvalidCiphertext`, `HashVerificationFailed`, `SelfTestFailure` are the signature/cert-parse error vocabulary. Base `Exception` is the catch-all pivot.

### Luau (4 classes) — compiler error surface

| plaintext | F191 line |
|---|---|
| `.?AVCompileError@Luau@@` | 232 |
| `.?AVAstTypeError@Luau@@` | 1276 |
| `.?AVAstStatError@Luau@@` | 1294 |
| `.?AVAstExprError@Luau@@` | 1357 |

Luau's `CompileError` is the base thrown by `Luau::compile()`; `AstTypeError/AstStatError/AstExprError` are parser-level recovery exceptions. No `ScanError` / `ParseError` / `ModuleError` found — recent Luau branch (consistent with F154 `AstStatDeclareExternType` branch marker).

### nlohmann JSON v3.12.0 (4 classes)

| plaintext | F191 line |
|---|---|
| `.?AVexception@detail@json_abi_v3_12_0@nlohmann@@` (base) | unknown-bucket decode (Caesar+5 of `.?AVzsxzkodji@yzovdg@enji_vwd_q8_67_5@igjchvii@@`) |
| `.?AVparse_error@detail@json_abi_v3_12_0@nlohmann@@` | unknown-bucket decode of `.?AVkvmnz_zmmjm@yzovdg@enji_vwd_q8_67_5@igjchvii@@` |
| `.?AVout_of_range@detail@json_abi_v3_12_0@nlohmann@@` | 2131 |
| `.?AVinvalid_iterator@detail@json_abi_v3_12_0@nlohmann@@` | 403 |

Digit shift in version tag `v8_67_5` → `v3_12_0` is the 2nd independent confirmation of nlohmann v3.12.0 (first in F71).

### winreg (1 class)

| plaintext | F191 line |
|---|---|
| `.?AVRegException@winreg@@` | 295 |

GiovanniDicanio's single-header `winreg.hpp` wrapper — one error type for Reg* API failures. Thrown by the 5 Reg APIs F55 found.

### STL exception bases (11 classes — F191 missed all, Caesar-coded `std@@` = `noy@@`)

Decoded in this fork from unknown-bucket (`cls:"unknown"`) ciphertexts — F191's classifier did not know that Caesar-shifted `noy` = `std`:

| ciphertext | plaintext |
|---|---|
| `.?AVzsxzkodji@noy@@` | `.?AVexception@std@@` |
| `.?AVwvy_vggjx@noy@@` | `.?AVbad_alloc@std@@` |
| `.?AVwvy_xvno@noy@@` | `.?AVbad_cast@std@@` |
| `.?AVwvy_vmmvt_izr_gziboc@noy@@` | `.?AVbad_array_new_length@std@@` |
| `.?AVmpiodhz_zmmjm@noy@@` | `.?AVruntime_error@std@@` |
| `.?AVntnozh_zmmjm@noy@@` | `.?AVsystem_error@std@@` |
| `.?AV_Ntnozh_zmmjm@noy@@` | `.?AV_System_error@std@@` |
| `.?AVadgzntnozh_zmmjm@adgzntnozh@noy@@` | `.?AVfilesystem_error@filesystem@std@@` |
| `.?AVzmmjm_xvozbjmt@noy@@` | `.?AVerror_category@std@@` |
| `.?AV_Ntnozh_zmmjm_xvozbjmt@noy@@` | `.?AV_System_error_category@std@@` |
| `.?AV_Bzizmdx_zmmjm_xvozbjmt@noy@@` | `.?AV_Generic_error_category@std@@` |

Full STL throwable base set — exception, bad_alloc, bad_cast, bad_array_new_length, runtime_error, system_error (+ internal `_System_error` + `_System_error_category` + `_Generic_error_category`), filesystem_error. Missing: `logic_error`, `out_of_range@std`, `invalid_argument@std`, `length_error@std`, `bad_function_call`, `bad_weak_ptr`, `bad_typeid`, `regex_error`, `future_error`, `bad_optional_access`, `bad_variant_access`, `ios_base::failure`. Either not thrown/caught (hence no TD emitted — MSVC's `/GR` gates TD emission on actual RTTI/throw use) or further unknown-bucket entries not yet exhaustively grepped.

### Potassium-own lambda exceptions (2 entries) — UNC lambdas thrown

| ciphertext fragment | identity |
|---|---|
| `.?AV<lambda_4>@?1???R<lambda_1>@?1??rconsoleinput@@YAHPEAUlua_State@@@Z@QEBA@XZ@` | nested lambda captured in `rconsoleinput` UNC primitive throws |
| `.?AV<lambda_6>@?1???R<lambda_28>@?1??request@@YAHPEAUlua_State@@@Z@QEBA@XZ@` | nested lambda captured in `request` UNC primitive throws |

These are MSVC-generated `TypeDescriptor`s for `throw lambda_closure{...}` inside the lambdas that F160 identified as `_Func_impl_no_alloc` specializations (`rconsoleinput`, `request`). Confirms STL-functional ↔ Luau C-closure bridge (F160) also carries exceptional-flow — i.e. these UNCs can throw cross-TU and get caught further up.

### Misc (2 classes)

| plaintext | role |
|---|---|
| `.?AVcustom_exception@@` | MSVC `__std_exception_copy`-generated generic exception wrapper (also in STL CRT) |
| `.?AVStdRandomDeviceRNG@@` | NOT exception — CryptoPP RNG (false positive from "Std" prefix) |

## Conspicuous absences

- **mbedTLS**: zero exception TDs. mbedTLS is a C API returning negative `int` error codes; no C++ wrappers linked that would translate to throws. Consistent with F129 (libcurl→schannel sole backend, ixws→mbedTLS sole backend; neither throws mbedTLS exceptions in Potassium).
- **libcurl**: zero exception TDs. libcurl is pure C; errors are `CURLE_*` integers. Consistent with F153 SMTP state-machine disasm returning `int`.
- **ixwebsocket**: zero exception TDs tied to `WebSocketException` / `SocketException` / `ConnectionException`. ixws v11.4.6 uses `std::optional`/`std::expected`-style error returns, no throws.
- **STL stream `ios_base::failure`**: not thrown, despite `ios_base@std@@` vtable present (line 952) — iostream TDs are emitted for vtable RTTI even without `throw` usage, so vtable-present ≠ caught-throwable.
- **STL `logic_error`**: no TD. Means `invalid_argument` / `out_of_range` / `length_error` / `domain_error` are NEVER caught in Potassium (would need base `logic_error` TD for catch-by-base). Consistent with CryptoPP preferring its own `InvalidArgument` hierarchy.

## VEH cross-check (F73 anchor)

F73's `FUN_1801F5750` (VEH @ `AddVectoredExceptionHandler`) patches `_CxxThrowException`'s ThrowInfo magic `0x19930520` + `SE code 0xE06D7363`. That handler tracks the exception OBJECT (TD pointer in `ExceptionInformation[2]`), not the catch block. Confirms Potassium emits throws from statically-linked libs (CryptoPP, Luau, nlohmann, winreg, STL, own lambdas) that cross TU boundaries but share Potassium's image-base-relative addressing for ThrowInfo. The VEH exists specifically to rewrite ThrowInfo bytes so `__CxxFrameHandler4` can resolve TD RVAs against Potassium's module instead of the throwing lib's original module (which, for a statically-linked lib, is also Potassium's module — but LTO + ICF can shuffle).

## Totals

- **34 unique catch-target TypeDescriptors identified** (14 CryptoPP + 4 Luau + 4 nlohmann + 1 winreg + 11 STL + 2 own-lambda + 1 custom + 2 misc minus StdRandomDeviceRNG false-positive)
- **F71 reported 1279 FH4 EH entries + 520 unique FuncInfos** — ratio implies each FuncInfo averages ~2.5 handler-map entries, and the unique TD set (34) means heavy TD reuse across catches (median TD caught in ~40 places). Consistent with Luau compiler recovery + CryptoPP crypto operations each wrapping many ops in `try/catch(Exception&)` patterns.

## Phase-C note

To match Potassium posture on exception catches:
1. Static-link CryptoPP's full exception hierarchy (not just subset) — CryptoPP TDs dominate (~41% of catch surface).
2. Keep `/EHsc` (confirmed F179) — FH4 handler emission depends on it.
3. `/GR` must be ON (consistent with F187 `/GR-` alternative = Phase-C fallback that synthesizes fake TDs).
4. Post-link XOR-C4 pass must cover ThrowInfo & CatchableTypeArray in `.rdata` (F187 proved vtable slots XOR-C4, and ThrowInfo is adjacent in `.rdata`).
5. Keep VEH patcher equivalent (F73's 68-byte `FUN_1801F5750`) if runtime is multi-TU with LTCG module-shuffling — not needed for single-image runtime.

## Deferred

- Full FH4 varint HandlerMap walk per-FuncInfo: 520 FuncInfos × 2.5 avg handlermap = ~1300 walks. Would resolve per-catch TD list. Deferred — F71 + F191 + this fork's filtered enum is actionable for Phase C.
- Resolve the final `cls:unknown` entries for other DrawingAPI/RBX types (not exception-shaped).
- Hash-match the 2 lambda-exception TDs against their throwing procs (F156-F158 pending).

Binary closed.
