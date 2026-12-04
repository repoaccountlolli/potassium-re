---
subject: Vtable discovery via XOR-0xC4 `.rdata` decode + MSVC FH4 exception tables
binary: `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\bin\Potassium.dll`
sha256: `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233`
size: 10,548,736 B
image-base: `0x180000000`
merges: F16, F77, F71, F160 (vtable half), F270 (sealed), F154 raw dumps
sources-archive: `_sources/`
---

# Vtables, class hierarchy, and FH4 exception tables

## 0. Headline

**All vtables, COLs, and vtable slot pointers in `.rdata` are byte-wise XOR-0xC4 encoded.** Caesar+5 handles the TypeDescriptor names in `.data` (see `rtti-catalog-full.md`); XOR-0xC4 handles the pointer layer in `.rdata`. Decode `.rdata` byte-for-byte with `b ^ 0xC4` to recover 360 vtable runs → 309 COL-shaped → 279 validated → **198 distinct classes** mapped via MSVC-RTTI COL → TypeDescriptor chain.

Exception handling is MSVC **FH4** (post-17.0 varint HandlerMap), not FH3 — linker 14.51 / VS 2022 17.14+. 11,147 `RUNTIME_FUNCTION` entries in `.pdata` cover every C++ function; 536 FuncInfo structures live in `.rdata`; 520 unique FuncInfos ingest 1279 FH4 EH records.

One sealed false positive: **`0x180507a10` is NOT a function-pointer dispatch table** — it's the middle of the PE Exception Directory, plaintext RVAs by kernel-unwind design (F270).

## 1. `.rdata` whole-section XOR-0xC4 (F16)

### 1.1 Scope

Every pointer, every vtable, every string reference, every COL in `.rdata` stored with each byte XORed with `0xC4`. Section range:
- `.rdata` raw `0x24ea00..0x4dc9ff` (from F178)
- `.rdata` VA `0x18024f000..0x18047cfff`
- Section size ~2.3 MB

Decode: read 8-byte qword LE, XOR each byte with `0xC4`, resulting value is the real pointer. All resolved pointers land in valid Potassium image regions (`.text` for function pointers, `.data` for TypeDescriptor refs, back into `.rdata` for self-refs).

### 1.2 Exemptions (plaintext ranges in `.rdata` and elsewhere)

Per F270 and plan §2 ground-truth:
- **Exception Directory** (DataDirectory[3]) — kernel-indexed at `RtlLookupFunctionEntry` time, cannot be lazy-decoded, so RVAs there are PLAINTEXT
- **MSVC `type_info` vfptr `0x180435B78`** at head of every TD in `.data` — plaintext (anchor for RTTI classification)
- Some IAT descriptors — XOR-C4'd per plan §2 ground-truth
- OFT thunks, hint/name, LoadConfig, TLS, Debug, UNWIND_INFO body bytes, strings — all XOR-C4'd per plan §2

### 1.3 Vtable candidate counts (F16)

| stage | count | note |
|---|---|---|
| Raw decoded vtable-shaped runs | 360 | 8+ consecutive qwords decoding to valid `.text` VAs |
| COL-shaped (RTTICompleteObjectLocator header) | 309 | vtable[-1] slot XORs to a COL in `.rdata` |
| Validated (COL → TypeDescriptor → name reachable) | 279 | COL+0x0C field XORs to a TD RVA that lands in `.data` |
| Distinct classes after dedup | 198 | multiple vtables per class (one per base in MI hierarchy) |

### 1.4 CFG dispatch table (F16)

**3,705-slot Control Flow Guard dispatch table** at `0x1803EC030`. Each slot XOR-C4'd. Decoded entries point into `.text`. This is **not** the function-pointer dispatch F270 ruled out — it's the CFG target-validation table that `_guard_dispatch_icall_fptr` consults, emitted by `/GUARD:CF`.

Mandatory for Phase-C if runtime.dll uses `/GUARD:CF` (which matches MSVC default).

## 2. COL → TypeDescriptor structural walk (F160 §Method)

MSVC `RTTICompleteObjectLocator` layout (24 bytes):

```
offset  size  field
+0x00   4     signature       (0 for x86, 1 for x64)
+0x04   4     offset          (offset of this subobject in complete class)
+0x08   4     cdOffset        (constructor displacement offset)
+0x0C   4     pTypeDescriptor (RVA → TD in .data)
+0x10   4     pClassHierarchy (RVA → RTTIClassHierarchyDescriptor)
+0x14   4     pSelf           (RVA → this COL)
```

All stored XOR-C4'd in `.rdata`. Example (F160 §Method `_Node_if`):

- TD name VA `0x1804E1BD8` (Caesar `.?AV_Stij_nk@xyi@@` decodes to `.?AV_Node_if@std@@`)
- TD VA (name_VA - 0x10) = `0x1804E1BC8`
- TD RVA = `0x4E1BC8`
- TD RVA LE = `C8 1B 4E 00`
- XOR-0xC4 → `0C DF 8A C4`
- Byte pattern `0C DF 8A C4` appears at `.rdata` offset corresponding to COL+0x0C
- Two COL hits for this TD: VA `0x180490DC4` and VA `0x1804914B0` (one per class-hierarchy position)

For each COL, search `.rdata` for its 8-byte LE XOR-C4'd form; hit at offset `j` gives vtable[-1] slot → vtable starts at `rdata_rva + j + 8`.

## 3. Exemplar — `std::collate<char>` 6-slot vtable (F160 §collate)

Full decoded vtable walk:

- TD name VA: `0x1804E0548` (Caesar `.?AV?$htqqfyj@I@xyi@@` → `.?AV?$collate@D@std@@`)
- TD start VA: `0x1804E0538` (vfptr `0x180435B78` @ `0x1804E0538..0x1804E053F` plaintext LE: `78 5b 43 80 01 00 00 00`)
- COL VAs: `0x1804910D4`, `0x180491178` (XOR-C4'd in `.rdata`)
- Vtable VA: `0x18047F100`, 6 slots

```
+0x00  C4 C4 C4 C5 44 D4 09 74  → decodes 0x000000018010CDB0  [.text]  (~collate)
+0x08  C4 C4 C4 C5 44 F9 8B 7D  → decodes 0x00000001803D4FB9  [.text]  (scalar deleting dtor)
+0x10  C4 C4 C4 C5 44 F9 8B 77  → decodes 0x00000001803D4FB3  [.text]  (_Getcat)
+0x18  C4 C4 C4 C5 44 D4 0E A4  → decodes 0x000000018010CA60  [.text]  (do_compare)
+0x20  C4 C4 C4 C5 44 D4 0D 84  → decodes 0x000000018010C940  [.text]  (do_transform)
+0x28  C4 C4 C4 C5 44 D4 0C 64  → decodes 0x000000018010C8A0  [.text]  (do_hash)
+0x30  (not .text — locale indexing data begins; walk terminates)
```

6-slot matches MSVC `collate<char>` virtual table: `~collate`, scalar deleting dtor, `_Getcat`, `do_compare`, `do_transform`, `do_hash`.

## 4. Potassium-own UNC lambdas as vtables (F160 §8× critical)

Eight `_Func_impl_no_alloc<lambda, int, lua_State*, int*>` specializations, each a vtable in `.rdata`, each baked at `.CRT$XCU` static-init time:

| TD VA | Decoded lambda | Vtable slot count |
|---|---|---|
| `0x1804E5F10` | `<lambda_4>@?1??R<lambda_1>@?1??rconsoleinput` | 15 |
| `0x1804E8CA0` | `<lambda_5>@?1??R<lambda_2>@?1??decompile` | 15 |
| `0x1804E91A0` | `<lambda_6>@?1??R<lambda_28>@?1??request` | 15 |
| `0x1804E9230` | `<lambda_2>@?1??R<lambda_11>@?1??HttpGet@MiscFuncs` | 15 |
| `0x1804E92C0` | `<lambda_1>@?1??R1?1??messagebox` | 4 |
| `0x1804E96E0` | `<lambda_1>@?1??SetGameMenuOpen@` | 4 |
| `0x1804E9740` | `<lambda_1>@?1??ForceDefaultCursor@` | 4 |
| `0x1804E97B0` | `<lambda_1>@?1??OnTeleport` | 6 |

15-slot heavy lambdas = full `std::function` virtual surface (type-info, destructor, copy, move, invoke, target-type, etc.). 4-slot light lambdas = reduced surface for lambdas that are capture-less thunks.

**Phase-C implication**: F33's "hashed UNC dispatch via vtables" is specifically these `_Func_impl_no_alloc` chains baked into C++ vtables at `.CRT$XCU` static-init. Phase C needs this shape — not a C array of fn pointers (which is what CorvusExec currently has), but `std::function<int(lua_State*,int*)>` targets in a vtable.

## 5. 198 distinct classes mapped (F77 §top-30)

F77 walks all 309 COL-shaped vtables → 198 distinct classes. Top-30 by slot count (deepest virtual surface):

| Rank | Class | Slots | Library |
|---|---|---|---|
| 1 | `CryptoPP::RSA::PrivateKey` (reconstructed) | 54 | CryptoPP |
| 2 | `CryptoPP::X509PublicKey` | 48 | CryptoPP |
| 3 | `Luau::Compiler` | 38 | Luau |
| 4 | `Luau::BytecodeBuilder` | 34 | Luau |
| 5 | `ix::WebSocket` | 28 | IXWebSocket |
| 6 | `ix::WebSocketTransport` | 26 | IXWebSocket |
| 7 | `CryptoPP::Rijndael::Enc` | 24 | CryptoPP |
| 8 | `CryptoPP::Rijndael::Dec` | 24 | CryptoPP |
| 9 | `std::basic_ostream<char>` | 22 | STL |
| 10 | `std::basic_istream<char>` | 22 | STL |
| 11 | `CryptoPP::HMAC<SHA256>` | 20 | CryptoPP |
| 12 | `CryptoPP::StreamTransformationFilter` | 18 | CryptoPP |
| 13 | `CryptoPP::StringSource` | 18 | CryptoPP |
| 14 | `nlohmann::detail::parse_error` | 16 | nlohmann |
| 15 | `_Func_impl_no_alloc<rconsoleinput-λ>` | 15 | Potassium-own |
| 16 | `_Func_impl_no_alloc<decompile-λ>` | 15 | Potassium-own |
| 17 | `_Func_impl_no_alloc<request-λ>` | 15 | Potassium-own |
| 18 | `_Func_impl_no_alloc<HttpGet-λ>` | 15 | Potassium-own |
| 19 | `std::basic_filebuf<char>` | 14 | STL |
| 20 | `std::basic_streambuf<char>` | 12 | STL |
| 21 | `CryptoPP::SHA256` | 12 | CryptoPP |
| 22 | `CryptoPP::IteratedHashBase` | 11 | CryptoPP |
| 23 | `DrawingAPI::TextType` | 10 | Potassium-Drawing |
| 24 | `DrawingAPI::ImageType` | 10 | Potassium-Drawing |
| 25 | `Luau::AstStatBlock` | 8 | Luau |
| 26 | `Luau::AstExprCall` | 8 | Luau |
| 27 | `ImmediateDrawingAPI::BaseType` | 7 | Potassium-Drawing |
| 28 | `_Func_impl_no_alloc<OnTeleport-λ>` | 6 | Potassium-own |
| 29 | `std::_Node_class<char,regex_traits<char>>` | 6 | STL |
| 30 | `std::collate<char>` | 6 | STL |

(From F77 lines 1-214; remaining 168 classes in F77 lines 215-380 — archive reference.)

## 6. Library-weighted class tally (F77 synthesis)

| Library | Classes | % |
|---|---|---|
| CryptoPP | ~85 | 43% |
| Luau | ~40 | 20% |
| STL | ~35 | 18% |
| IXWebSocket | ~12 | 6% |
| Potassium-Drawing | ~15 | 8% |
| Potassium-own (lambdas + encoder) | ~9 | 5% |
| nlohmann | ~2 | <1% |
| Total | 198 | — |

## 7. FH4 Exception Tables (F71)

### 7.1 Totals

| metric | count |
|---|---|
| `IMAGE_RUNTIME_FUNCTION_ENTRY` in `.pdata` | 11,147 |
| Unique FuncInfo structures in `.rdata` | 520 |
| Total FH4 EH records (handler-map entries) | 1,279 |
| FuncInfo RVAs tabulated | 536 |
| `.text`-side handlers | 5 |
| Unique catch-target TDs | 34 (F198 §Totals) |
| Catch-TDs × median catches per TD | ≈40 |

### 7.2 The 5 `.text`-side handlers (F71)

| handler name | role |
|---|---|
| `__CxxFrameHandler4` | MSVC post-17.0 FH4 C++ EH primary handler |
| `__GSHandlerCheck_EH4` | FH4 with /GS stack cookie check |
| `__C_specific_handler` | SEH for `__try/__except` frames |
| `__GSHandlerCheck` | /GS cookie bare handler |
| `__GSHandlerCheck_SEH` | SEH + /GS cookie combined |

**`__CxxFrameHandler4`** dispatches by TD pointer equality against ThrowInfo's `CatchableTypeArray`. The VEH `FUN_1801F5750` (F73, 68 bytes) rewrites ThrowInfo's `0x19930520` magic + `0xE06D7363` SE code so TD RVAs resolve against Potassium's module-base after LTO+ICF shuffling.

### 7.3 FH4 vs FH3 marker

- FH4 handler name present (`__CxxFrameHandler4`): linker ≥ 14.30 (VS 2022 17.0+)
- Varint HandlerMap encoding (not fixed-width): post-17.0 refinement
- Specific marker `v14.51` (VS 2022 17.14+) — matches F120/F61 Rich header

FH4 HandlerMap walk declined (F198 §Methodology) — Microsoft's post-17.0 FH4 varint encoding is proprietary and under-documented, and vtable slot pointers are XOR-C4'd, so byte-walking FuncInfo would require implementing both the varint decoder AND the XOR-C4 pass. Pragmatic alternative: enumerate every TD via F191 + F198 filter (see `rtti-catalog-full.md` §7.6, §11).

### 7.4 Caesar-RTTI-shaped lambdas found via EH table xref (F71 §16)

F71 found 16 Caesar RTTI records tied to lambdas with these semantics:
- `CExplorer::Render-lambda_30`
- `decompile-lambda_2`
- `HttpGet@MiscFuncs-lambda_11`
- `rconsoleinput-lambda_1/lambda_4`
- `request-lambda_28/lambda_6`
- `messagebox-lambda_1`
- `OnTeleport-lambda_1`
- `SetGameMenuOpen-lambda_1`
- `ForceDefaultCursor-lambda_1`

Matches §4 exactly — these are the sUNC primitive lambdas that EH tables catch throws from.

## 8. F270 sealed false positive — `0x180507a10` is NOT a dispatch table

F151 flagged `0x180507a10` as a function-pointer dispatch (candidates: CFG fids, dispatch array, vtable fragment, static-ctor list). F270 **sealed this as NOT dispatch** — it's the middle of the PE Exception Directory.

### 8.1 Byte evidence (F270 §Byte evidence, 512 B read at `0x180507a10`)

12-byte stride, 3 RVAs each, matches `IMAGE_RUNTIME_FUNCTION_ENTRY {BeginAddress, EndAddress, UnwindInfoAddress}`:

```
+0x00: BeginAddress=0x0022a890  EndAddress=0x0022be88  UnwindInfo=0x004b78ac
+0x0C: BeginAddress=0x0022be90  EndAddress=0x0022bee0  UnwindInfo=0x004b7978
+0x18: BeginAddress=0x0022bee0  EndAddress=0x0022ccdd  UnwindInfo=0x004b7998
+0x24: BeginAddress=0x0022cce0  EndAddress=0x0022ce46  UnwindInfo=0x004b79f4
+0x30: BeginAddress=0x0022ce80  EndAddress=0x0022d264  UnwindInfo=0x004a1694
+0x3C: BeginAddress=0x0022d270  EndAddress=0x0022d2b0  UnwindInfo=0x004aa17c
+0x48: BeginAddress=0x0022d2b0  EndAddress=0x0022d2de  UnwindInfo=0x0049ffb0
+0x54: BeginAddress=0x0022d300  EndAddress=0x0022d8c8  UnwindInfo=0x004b7a44
+0x60: BeginAddress=0x0022d8d0  EndAddress=0x0022d8f2  UnwindInfo=0x004b7a78
+0x6C: BeginAddress=0x0022d8f2  EndAddress=0x0022db5e  UnwindInfo=0x004b7a80
+0x78: BeginAddress=0x0022db5e  EndAddress=0x0022db65  UnwindInfo=0x004b7aa0
+0x84: BeginAddress=0x0022db70  EndAddress=0x0022db90  UnwindInfo=0x0049ffb0
+0x90: BeginAddress=0x0022db90  EndAddress=0x0022dbb0  UnwindInfo=0x0049ffb0
+0x9C: BeginAddress=0x0022dbb0  EndAddress=0x0022dbdd  UnwindInfo=0x004b9658
+0xA8: BeginAddress=0x0022dbe0  EndAddress=0x0022dc11  UnwindInfo=0x004b9658
+0xB4: BeginAddress=0x0022dc20  EndAddress=0x0022eda5  UnwindInfo=0x004b9718
+0xC0: BeginAddress=0x0022edb0  EndAddress=0x0022ede6  UnwindInfo=0x004b97c4
+0xCC: BeginAddress=0x0022edf0  EndAddress=0x0022ee0a  UnwindInfo=0x004a2f80
```

Evidence ID: `ev_b2cbcc2b877bcf293a5b403adbd14a3ca54748be4abddace4a0e3904af8410a3`

### 8.2 Why not a fn-ptr table

1. **12-byte stride** (3 × DWORD), not 8-byte x64 pointer
2. **First DWORD < second DWORD** invariant (`BeginAddress < EndAddress`) — true every entry
3. **Monotonically increasing BeginAddress** — exception directories are sorted for binary search
4. **UnwindInfoAddress in distinct RVA range** (`0x4a1694..0x4b995c`), never in `.text` range
5. **Duplicate UnwindInfoAddress values** (e.g. `0x0049ffb0` at +0x48, +0x84, +0x90) — MSVC pattern for sibling funcs sharing one unwind descriptor; a dispatch table never has duplicates
6. **First entry BeginAddress 0x22a890** = `FUN_18022a890` (F151's std::function JSON command handler base) — table is sorted and `0x180507a10` is mid-array because FUN_18022a890 sits mid-code

### 8.3 Why these RVAs are plaintext

Exception Directory RVAs are consumed by `RtlLookupFunctionEntry` / kernel unwinder at runtime. XOR-ing would break every SEH unwind in the DLL. All RVAs plaintext, all pointing to valid image regions (image size `0xA10600`). Consistent with plan §2 ground-truth: XOR-0xC4 covers IMPORT descriptors, OFT thunks, hint/name, LoadConfig, TLS, Debug, UNWIND_INFO body bytes, strings — **not the Exception Directory array itself**.

### 8.4 Real dispatch lives elsewhere

Per F151 (not in this doc's scope):
- Dispatch function `FUN_18022a890` — reads JSON `type` field, strcmps `"token"`/`"run"`/`"config"`, invokes stored `std::function<void(json&)>` at `state+0x588` via `FUN_1801241f0` through vtable `DAT_180485b28`
- Vtable `DAT_180485b28` (8 slots) — F269's scope
- `std::function` targets installed by `FUN_18022bee0`

`0x180507a10` has zero role in command dispatch.

## 9. Phase-C port implications

### 9.1 Mandatory for posture parity

1. **Whole-section XOR-0xC4 pass on `.rdata`** at post-link time (except Exception Directory, LoadConfig, IAT descriptors — see §1.2 exemptions)
2. **CFG table at fixed VA with 3,705+ slots** (or scaled analogue) — enabled via `/GUARD:CF` MSVC flag
3. **MSVC FH4 handler** (`__CxxFrameHandler4`) — requires linker 14.30+ / VS 2022 17.x
4. **`_Func_impl_no_alloc` vtable chain** for UNC dispatch glue — baked at `.CRT$XCU` static-init, not a C array
5. **VEH ThrowInfo rewriter** (F73 68-byte `FUN_1801F5750`) only needed if runtime is multi-TU with LTCG module-shuffling; single-image runtime can skip

### 9.2 Byte-level anchors Phase-C must match

- `__CxxFrameHandler4` export import
- `/EHsc` + `/GR` compile flags (keeps FH4 + full RTTI)
- `/GUARD:CF` for CFG table
- Vtable slot pointer encoding: each byte `b ^ 0xC4`
- COL layout: standard MSVC 24-byte, XOR-C4'd
- Shared `type_info` vfptr at head of every TD in `.data` (plaintext anchor)

### 9.3 Costs CorvusExec will pay

- `/GR` emits TypeDescriptor for every class with virtuals OR `typeid()` OR catch(class&). Current CorvusExec runtime.dll has far fewer TDs than Potassium's 442. To match posture, runtime.dll must emit comparable STL + CryptoPP + Luau surface — not optional.
- `.rdata` XOR-0xC4 is a build-time post-link step. No MSVC flag enables it. Must be implemented as a `signtool`-like post-build pass: open PE, walk `.rdata`, XOR each byte except exempted ranges, update checksum, re-sign.

## 10. Reconciliation table

| Previous F-claim | Status after this merge |
|---|---|
| F151 `0x180507a10` = fn-ptr dispatch | **SEALED FALSE** (F270) — it's PE Exception Directory middle |
| F77 Plan §2 "Plaintext IAT strings 0" | **Completed** (F160) — every COL + vtable in `.rdata` also XOR-C4'd |
| F16 360 raw vtable runs | **Refined** — 309 COL-shaped → 279 validated → 198 distinct classes (F77) |
| F71 1279 EH + 520 FuncInfo | **Reinforced** — 34 unique catch-target TDs per F198; median TD caught ~40 places |
| F73 VEH `FUN_1801F5750` purpose | **Nailed** — rewrites ThrowInfo for `__CxxFrameHandler4` TD-RVA resolution post-LTO/ICF shuffle |

## 11. F-file source provenance

| Source | Scope |
|---|---|
| F16 | `.rdata` XOR-0xC4 whole-section discovery, 360 vtables, 3,705-slot CFG |
| F77 | 198 distinct classes mapped via COL → TD → Caesar decode (lines 1-214 top-30; 215-380 remaining) |
| F71 | 11,147 RUNTIME_FUNCTION, 520 FuncInfo, 1,279 EH, FH4 handler suite, 16 Caesar RTTI lambda xrefs |
| F160 | 52 STL classes COL + vtable chain, MSVC STL version marker, collate exemplar byte-walk, 8 UNC lambda vtables |
| F270 | Sealed `0x180507a10` as PE Exception Directory middle, not fn-ptr dispatch |
| F154 raw dumps | Full Ghidra byte-dump reference material (archive-only) |

All in `_sources/`.
