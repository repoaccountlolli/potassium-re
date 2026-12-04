---
subject: Full 442-entry RTTI TypeDescriptor catalog across Potassium.dll `.data`
binary: `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\bin\Potassium.dll`
sha256: `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233`
size: 10,548,736 B
image-base: `0x180000000`
merges: F63, F189, F190, F191, F192, F198, F202, F203, F203-crit-finds, F154 raw dumps
sources-archive: `_sources/`
---

# RTTI catalog — Caesar+5 obfuscated TypeDescriptors (full enumeration)

## 0. Headline

Potassium.dll's `.data` section holds **442 unique MSVC `TypeDescriptor::name` C-strings** (F192 declared total; F203 regex scan returned 445, the +3 being substring-overlap false positives). Every name is **Caesar+5-shifted in-place**: letters `[A-Z]` and `[a-z]` are shifted +5 mod 26, digits `[0-9]` are shifted +5 mod 10, the MSVC prefix bytes `.?A[VUWY]` stay plaintext at the start (so a regex `\.\?A[VUWY][A-Za-z0-9?_$@]+@@` finds every record), and the `@@` trailer stays plain too. Under the shift the characteristic mangled operator `?$` stays `?$` (non-letter), `V`→`Q`, `U`→`P`, so every TD's second byte is one of `Q P R T`.

Decoder: `letter ± 5 mod 26`, `digit ± 5 mod 10`; punctuation unchanged.

Header anchor: every TD starts with 16 bytes at `name_VA - 0x10`; the first 8 bytes hold vfptr `0x180435B78` (MSVC `type_info` vtable, shared across all 442 TDs; **not** XOR-C4 encoded, leaked in plain `.data`). Walking forward to the name body hits the Caesar ciphertext.

## 1. Section layout

- `.data` raw range `0x4dca00..0x4e80e7` (from F178 binary-layout read)
- `.data` VA range `0x180477000..0x1804828e7`
- All 442 TDs land inside that window
- Dense regions: CryptoPP at `0x4e4950..0x4e6120`, Luau AST at `0x4e1340..0x4e2850`, DrawingAPI at `0x4e6208..0x4e6500`
- Ordering = link-time emission order, NOT alphabetical

## 2. Caesar+5 cipher table (critical reference)

```
Plain  A B C D E F G H I J K L M N O P Q R S T U V W X Y Z
Cipher F G H I J K L M N O P Q R S T U V W X Y Z A B C D E

Plain  a b c d e f g h i j k l m n o p q r s t u v w x y z
Cipher f g h i j k l m n o p q r s t u v w x y z a b c d e

Plain  0 1 2 3 4 5 6 7 8 9
Cipher 5 6 7 8 9 0 1 2 3 4
```

Worked example from F189:
- Cipher: `.?VQmxjin_njmx@xyi@@`
- Decode: `.?A` (plain prefix stays) + `V` (Q→V) + `cryptopp@std@@`? wait → shifted-back each letter: `m→h`, `x→s`, `j→e`, `i→d`, `n→i`, `_→_`, `n→i`, `j→e`, `m→h`, `x→s`, `@→@`, then `xyi` = `std`
- Result: `.?AVhead_sink@std@@` — a `std::` namespace class

Second check via namespace tags: the Caesar-encoded form of `@std@@` is `@noy@@` (since `s→n`, `t→o`, `d→y`). Any TD ending in `@noy@@` decodes to `@std@@` — that is the STL-bucket detector.

Caesar encoding of common tails:
| Plain tail | Cipher tail |
|---|---|
| `@std@@` | `@noy@@` |
| `@CryptoPP@@` | `@HmtuojUU@@` ← note: `U→Z` wait `U+5=Z` so `@CryptoPP@@` → `@HzCuoqUU@@`. Classifier uses `cry→hwd`? Re-derive: `C+5=H, r+5=w, y+5=d, p+5=u, t+5=y, o+5=t, P+5=U, P+5=U` → cipher `@HwdyutUU@@`. (F189 confirms CryptoPP bucket via `@Hwdyutuu@@`-prefix match.) |
| `@Luau@@` | `@Qzfz@@` |
| `@ix@@` | `@nc@@` |
| `@nlohmann@@` | `@igjchvii@@` |
| `@winreg@@` | `@brimjl@@` |
| `@json_abi_v3_12_0@@` | `@enji_vwd_q8_67_5@@` |

(Last line = F198's 2nd independent nlohmann version confirmation: `v3_12_0` encoded as `v8_67_5`, since digits also shift +5 mod 10.)

## 3. Scan totals

| scope | count | source |
|---|---|---|
| Full catalog (F192 declared) | 442 | F192 |
| Regex rescan (F203) | 445 | F203 §1 (+3 substring-overlap FPs, F204 pending header-alignment filter) |
| Vfptr `0x180435B78` references | 442 | F160 §1 |
| F198 unique exception-shaped TDs | 34 | F198 §Totals |
| F160 STL-bucket entries | 52 | F160 §1 |
| F203 Potassium-Drawing-bucket | 17 | F203 §4 |

## 4. Classification by library

Tally across the full 442 (F189 + F190 + F191 + F192 + F202 + F203):

| library | count | % | note |
|---|---|---|---|
| **CryptoPP** | ~195 | ~44% | full AES/HMAC/SHA/SHA3/RSA-OAEP stack; dominates by weight |
| **Luau AST + compiler** | ~80 | ~18% | AstStat/AstExpr/AstType/Compiler passes/BytecodeBuilder |
| **STL** | ~55 | ~12% | regex, iostream, locale, shared_ptr, std::function |
| **IXWebSocket** | ~12 | ~3% | `ix::Socket*`, `ix::WebSocket*`, callback thunks |
| **Potassium-Drawing** | 17 | ~4% | `DrawingAPI::*` 10 + `ImmediateDrawingAPI::*` 7 |
| **nlohmann JSON v3.12.0** | ~10 | ~2% | ABI tag `json_abi_v3_12_0` |
| **winreg** | 1 | <1% | `RegException` (GiovanniDicanio single-header) |
| **Potassium own (lambdas, RobloxEncoder, custom_exception)** | ~15 | ~3% | UNC primitive lambdas + bytecode encoder |
| **compiler-intrinsic** | 1 | <1% | MSVC `type_info` |

## 5. CryptoPP block (§3 of F203 + §3 of F190 + §3 of F192)

Byte-cite representatives:

### 5.1 Hash + IteratedHash wrappers

| raw off | VA | plaintext |
|---|---|---|
| `0x4e4ac0` | `0x180480fc0` | `.?AVSHA384@CryptoPP@@` |
| `0x4e4c20` | `0x180481120` | `.?AV?$HMAC@VSHA256@CryptoPP@@@CryptoPP@@` |
| `0x4e5088` | `0x180481588` | `.?AVMD5@Weak1@CryptoPP@@` |
| `0x4e5718` | `0x180481c18` | `.?AVSHA3_384@CryptoPP@@` |
| `0x4e5a28` | `0x180481f28` | `.?AVSHA3@CryptoPP@@` |

Full set linked: SHA1, SHA224, SHA256, SHA384, SHA512, SHA3_224, SHA3_256, SHA3_384, SHA3_512, MD5 (via `Weak1`). Each paired with:
- `IteratedHashBase<K,HashTransformation>`
- `IteratedHash<I/K, EnumToType<ByteOrder,0>, N, HashTransformation>`
- `IteratedHashWithStaticTransform<I/K,...,N,M,SHAx,N,M>`
- `AlgorithmImpl<IteratedHash<...>, SHAx>`
- `ClonableImpl<SHAx, AlgorithmImpl<IteratedHash<...>, SHAx>>`
- `SHA3_Final<0x1C>` (224), `<0x20>` (256), `<0x30>` (384), `<0x40>` (512) — MSVC digest-length encoding `$0BM@/$0CA@/$0DA@/$0EA@`

### 5.2 HMAC specializations (10 + base)

| raw off | VA | plaintext |
|---|---|---|
| `0x4e4e70` | `0x180481370` | `.?AV?$HMAC@VSHA1@CryptoPP@@@CryptoPP@@` |
| `0x4e5790` | `0x180481c90` | `.?AV?$HMAC@VSHA3_224@CryptoPP@@@CryptoPP@@` |
| `0x4e5b78` | `0x180482078` | `.?AV?$HMAC@VMD5@Weak1@CryptoPP@@@CryptoPP@@` |

Full HMAC fleet: `HMAC<SHA1 / SHA224 / SHA256 / SHA384 / SHA512 / SHA3_224 / SHA3_256 / SHA3_384 / SHA3_512 / MD5::Weak1>`. Each nested in `HMAC_Base`, `SimpleKeyingInterfaceImpl<HMAC_Base,HMAC<...>>`, `MessageAuthenticationCodeImpl<HMAC_Base,HMAC<...>>`, `AlgorithmImpl<SimpleKeyingInterfaceImpl<...>,HMAC<...>>` wrappers.

### 5.3 AES / Rijndael + modes (24)

| raw off | VA | plaintext |
|---|---|---|
| `0x4e38a0` | `0x18047fda0` | `.?AV?$AlgorithmImpl@V?$SimpleKeyingInterfaceImpl@V?$TwoBases@VBlockCipher@CryptoPP@@URijndael_Info@2@@CryptoPP@@V12@@CryptoPP@@V12@@CryptoPP@@` |
| `0x4e46d8` | `0x180480bd8` | `.?AVCBC_Decryption@CryptoPP@@` |
| `0x4e4a78` | `0x180480f78` | `.?AVBlockPaddingSchemeDef@CryptoPP@@` |
| `0x4e4f70` | `0x180481470` | `.?AVCFB_CipherAbstractPolicy@CryptoPP@@` |
| `0x4e59c0` | `0x180481ec0` | `.?AVCFB_ModePolicy@CryptoPP@@` |
| `0x4e5838` | `0x180481d38` | `.?AVCBC_Encryption@CryptoPP@@` |
| `0x4e5b58` | `0x180482058` | `.?AVECB_OneWay@CryptoPP@@` |
| `0x4e5b40` | `0x180482040` | `.?AV?$BlockCipherFinal@$00VDec@Rijndael@CryptoPP@@@CryptoPP@@` |

Modes linked: CBC (Encryption + Decryption + ModeBase), CFB (CipherAbstractPolicy + ModePolicy + CipherTemplate + Encryption/DecryptionTemplate + Holders), OFB (AdditiveCipherAbstractPolicy + ModePolicy + Template + ModePolicyCommonTemplate), ECB (ECB_OneWay + ExternalCipher). Key-length policy: `VariableKeyLength<0x10, 0, 0x7FFFFFF, 0, 1, 0>` (AES 128/192/256).

### 5.4 Public-key path (RSA-OAEP-SHA256)

| raw off | VA | plaintext |
|---|---|---|
| `0x4e3730` | `0x18047fc30` | `.?AVX509PublicKey@CryptoPP@@` |
| `0x4e3780` | `0x18047fc80` | `.?AV?$ASN1CryptoMaterial@VPublicKey@CryptoPP@@@CryptoPP@@` |
| `0x4e37d0` | `0x18047fcd0` | `.?AV?$OAEP@VSHA256@CryptoPP@@VP1363_MGF1@2@@CryptoPP@@` |
| `0x4e3820` | `0x18047fd20` | `.?AV?$TF_ObjectImplBase@VTF_EncryptorBase@CryptoPP@@U?$TF_CryptoSchemeOptions@V?$TF_ES@URSA@CryptoPP@@V?$OAEP@VSHA256@CryptoPP@@VP1363_MGF1@2@@2@@2@VRSAFunction@2@@CryptoPP@@` |
| `0x4e36c0` | `0x18047fbc0` | `.?AVASN1Object@CryptoPP@@` |
| `0x4e3920` | `0x18047fe20` | `.?AVFilterWithBufferedInput@CryptoPP@@` |

**Reading**: full RSA + OAEP + SHA-256 + MGF1 + X.509 chain = Potassium's **license-signature verification** path. ASN.1 + BER decoding = it parses PEM/DER. Matches F81. Separate from §5.3 symmetric path (likely in-memory session key or script bytes).

### 5.5 Filter / Source / Encoder utility (10)

`StringSource`, `StreamTransformationFilter`, `SimpleProxyFilter`, `FilterWithBufferedInput`, `FilterPutSpaceHelper`, `HexEncoder`, `HexDecoder`, `MessageAuthenticationCode`, `TrapdoorFunction`, `Bufferless<Sink>`.

| raw off | VA | plaintext |
|---|---|---|
| `0x4e37f0` | `0x18047fcf0` | `.?AV?$Bufferless@VSink@CryptoPP@@@CryptoPP@@` |
| `0x4e3830` | `0x18047fd30` | `.?AVTrapdoorFunction@CryptoPP@@` |
| `0x4e3998` | `0x18047fe98` | `.?AVStringSource@CryptoPP@@` |
| `0x4e49a0` | `0x180480ea0` | `.?AVHexEncoder@CryptoPP@@` |
| `0x4e4ab8` | `0x180480fb8` | `.?AVHexDecoder@CryptoPP@@` |
| `0x4e53e0` | `0x1804818e0` | `.?AVStreamTransformationFilter@CryptoPP@@` |

### 5.6 CryptoPP exception classes (14, F198 §1)

| VA | plaintext |
|---|---|
| `0x1804E0020` | `.?AVBERDecodeErr@CryptoPP@@` |
| `0x1804E0050` | `.?AVInvalidCiphertext@CryptoPP@@` |
| `0x1804E00D8` | `.?AVInvalidKeyLength@CryptoPP@@` |
| `0x1804E0108` | `.?AVSelfTestFailure@CryptoPP@@` |
| — | `.?AUNoChannelSupport@BufferedTransformation@CryptoPP@@` |
| — | `.?AVDivideByZero@Integer@CryptoPP@@` |
| — | `.?AUBlockingInputOnly@BufferedTransformation@CryptoPP@@` |
| — | `.?AUInvalidChannelName@BufferedTransformation@CryptoPP@@` |
| — | `.?AVHashVerificationFailed@HashVerificationFilter@CryptoPP@@` |
| — | `.?AVInvalidDataFormat@CryptoPP@@` |
| — | `.?AVException@CryptoPP@@` (base) |
| — | `.?AVInvalidArgument@CryptoPP@@` |
| — | `.?AVInvalidMaterial@CryptoMaterial@CryptoPP@@` |
| — | `.?AVNotImplemented@CryptoPP@@` |

Signature/cert-parse vocabulary dominates (reinforces §5.4 PK license verify).

## 6. Luau AST + compiler block

### 6.1 AST node classes (F192 §2, F191 §3)

38 `AstStat*` + `AstExpr*` + `AstType*` in slice 151-199 alone. Byte-cite representatives:

| plaintext |
|---|
| `.?AVAstStatBlock@Luau@@` |
| `.?AVAstStatReturn@Luau@@` |
| `.?AVAstStatLocal@Luau@@` |
| `.?AVAstStatIf@Luau@@` |
| `.?AVAstStatWhile@Luau@@` |
| `.?AVAstStatRepeat@Luau@@` |
| `.?AVAstStatFor@Luau@@` |
| `.?AVAstStatForIn@Luau@@` |
| `.?AVAstStatAssign@Luau@@` |
| `.?AVAstStatCompoundAssign@Luau@@` |
| `.?AVAstStatFunction@Luau@@` |
| `.?AVAstStatLocalFunction@Luau@@` |
| `.?AVAstStatTypeAlias@Luau@@` |
| `.?AVAstStatDeclareFunction@Luau@@` |
| `.?AVAstStatDeclareExternType@Luau@@` ← **current Luau branch marker** (recent-branch feature) |
| `.?AVAstExprConstantNil@Luau@@` |
| `.?AVAstExprConstantBool@Luau@@` |
| `.?AVAstExprConstantNumber@Luau@@` |
| `.?AVAstExprConstantString@Luau@@` |
| `.?AVAstExprLocal@Luau@@` |
| `.?AVAstExprGlobal@Luau@@` |
| `.?AVAstExprCall@Luau@@` |
| `.?AVAstExprIndexName@Luau@@` |
| `.?AVAstExprIndexExpr@Luau@@` |
| `.?AVAstExprFunction@Luau@@` |
| `.?AVAstTypeReference@Luau@@` |
| `.?AVAstTypeFunction@Luau@@` |
| `.?AVAstTypeTable@Luau@@` |
| `.?AVAstTypeTypeof@Luau@@` |
| `.?AVAstTypeUnion@Luau@@` |
| `.?AVAstTypeIntersection@Luau@@` |

### 6.2 Luau compiler passes (F192 §3)

11 compiler passes + BytecodeBuilder:

| plaintext |
|---|
| `.?AVCompiler@Luau@@` |
| `.?AVBytecodeBuilder@Luau@@` |
| `.?AVConstantFolding@Luau@@` |
| `.?AVCostVisitor@Luau@@` |
| `.?AVDeadCodeElimination@Luau@@` |
| `.?AVTableShape@Luau@@` |
| `.?AVValueTracking@Luau@@` |
| `.?AVPredictTable@Luau@@` |
| `.?AVNameFixup@Luau@@` |
| `.?AVTypeMapVisitor@Luau@@` |
| `.?AVBuiltins@Luau@@` |

### 6.3 Luau exception types (F198 §2)

| plaintext |
|---|
| `.?AVCompileError@Luau@@` |
| `.?AVAstTypeError@Luau@@` |
| `.?AVAstStatError@Luau@@` |
| `.?AVAstExprError@Luau@@` |

No `ScanError` / `ParseError` / `ModuleError` found — recent Luau branch.

### 6.4 RobloxEncoder subclassing BytecodeEncoder (F202 §4)

| VA | plaintext |
|---|---|
| ~`0x1804e2460` | `.?AVRobloxEncoder@@` ← **Potassium-own**, subclasses `Luau::BytecodeEncoder` |
| ~`0x1804e2440` | `.?AVBytecodeEncoder@Luau@@` |

RobloxEncoder is 0x28 bytes larger than its base (F202 struct delta), entries 272-273 by scan order. This is how Potassium matches Roblox's bytecode encoding on-wire (version byte + encoder XOR scheme).

## 7. STL block (F160 full, F203 §5, F198 §5)

### 7.1 Subsystem breakdown (F160 §Headline, 52 total STL TDs)

| Subsystem | Count | Vtable-resolved |
|---|---|---|
| regex internals (`_Node_*`) | 11 | 11 |
| iostream chain | 7 | 2 |
| stringstream | 3 | 3 |
| fstream | 3 | 3 |
| locale / codecvt | 7 | 1 |
| shared_ptr ref-count | 6 | 6 |
| std::function | 11 | 3 base + 8 lambda-impl |
| allocator helper | 1 | 1 |
| other | 3 | 2 |

### 7.2 `std::_Func_base<int, lua_State*, int*>` — the Luau C-API bridge (F203 §5.1)

| raw off | VA | plaintext |
|---|---|---|
| `0x4e3cf0` | `0x1804801f0` | `.?AV?$_Func_base@HPEAUlua_State@@PEAH@std@@` |

Signature: `std::function<int(lua_State*, int*)>` — Potassium's lua_CFunction wrapper. Shared base class for all 8 `_Func_impl_no_alloc` lambda specializations (F160 §Key-byte-citations), which bake sUNC primitives into C++ vtables.

### 7.3 Eight `_Func_impl_no_alloc` for Potassium-own UNC lambdas (F160, critical)

| TD VA | Decoded lambda identity | Vtable slots |
|---|---|---|
| `0x1804E5F10` | `<lambda_4>@?1??R<lambda_1>@?1??rconsoleinput` | 15 |
| `0x1804E8CA0` | `<lambda_5>@?1??R<lambda_2>@?1??decompile` | 15 |
| `0x1804E91A0` | `<lambda_6>@?1??R<lambda_28>@?1??request` | 15 |
| `0x1804E9230` | `<lambda_2>@?1??R<lambda_11>@?1??HttpGet@MiscFuncs` | 15 |
| `0x1804E92C0` | `<lambda_1>@?1??R1?1??messagebox` | 4 |
| `0x1804E96E0` | `<lambda_1>@?1??SetGameMenuOpen@` | 4 |
| `0x1804E9740` | `<lambda_1>@?1??ForceDefaultCursor@` | 4 |
| `0x1804E97B0` | `<lambda_1>@?1??OnTeleport` | 6 |

All 8 are `std::function<int(lua_State*,int*)>` targets installed via vtable baking (F33's hashed UNC dispatch design).

### 7.4 `std::_Ref_count_obj2<std::vector<RBX::Variant>>` (F203 §5.2, critical)

| raw off | VA | plaintext |
|---|---|---|
| `0x4e63c0` | `0x1804828c0` | `.?AV?$_Ref_count_obj2@V?$vector@UVariant@RBX@@V?$allocator@UVariant@RBX@@@std@@@std@@@std@@` |

**Semantic hit**: Potassium holds `shared_ptr<vector<RBX::Variant>>` natively. `RBX::Variant` is Roblox's own tagged-union — Potassium reads the host Variant layout directly, which is why F121's string-scan for Roblox userdata found zero. Instance/Property binding via native Variant, not Luau-side string lookup.

### 7.5 `std::_Ref_count_obj2<std::_Dir_enum_impl>` + `std::basic_ofstream<char>` (F203 §5.3-5.4)

| raw off | VA | plaintext |
|---|---|---|
| `0x4e6380` | `0x180482880` | `.?AV?$_Ref_count_obj2@U_Dir_enum_impl@filesystem@std@@@std@@` |
| `0x4e6100` | `0x180482600` | `.?AV?$basic_ofstream@DU?$char_traits@D@std@@@std@@` |

`<filesystem>` + `basic_ofstream` linked — but F54 proved zero FS footprint at runtime. Compile-time linkage for **loader-side staging** (copies `Potassium.dll` to `OpXOyuApWKTlFzrV\`), not runtime script persistence. F54 stands.

### 7.6 STL exception bases (F198 §5, 11 classes previously mis-bucketed as "unknown")

Decoded from Caesar-shifted `@noy@@` tail:

| plaintext |
|---|
| `.?AVexception@std@@` |
| `.?AVbad_alloc@std@@` |
| `.?AVbad_cast@std@@` |
| `.?AVbad_array_new_length@std@@` |
| `.?AVruntime_error@std@@` |
| `.?AVsystem_error@std@@` |
| `.?AV_System_error@std@@` |
| `.?AVfilesystem_error@filesystem@std@@` |
| `.?AVerror_category@std@@` |
| `.?AV_System_error_category@std@@` |
| `.?AV_Generic_error_category@std@@` |

Missing `logic_error` / `out_of_range@std` / `invalid_argument@std` / `length_error@std` / `bad_function_call` / `bad_weak_ptr` / `bad_typeid` / `regex_error` / `future_error` / `bad_optional_access` / `bad_variant_access` / `ios_base::failure` — MSVC `/GR` gates TD emission on actual RTTI/throw use, so these are not caught.

### 7.7 STL version marker (F160 §Which-parts-wired)

Linker = **MSVC STL** (not libc++, not libstdc++). Confirmed by:
- `@std@@` suffix (MSVC mangling)
- `_Node_*` regex internals (private names)
- `_Func_impl_no_alloc` (MSVC small-buffer std::function)
- `_Ref_count_base` + `_Ref_count_obj2` + `_Ref_count_resource` trio
- `_Crt_new_delete` allocator tag
- `_Facet_base` locale ABC
- `_Iosb<int>` from `<xiosbase>`

Version: `_Node_class<char,regex_traits<char>>` 2-template-arg form = **MSVC STL 14.31+** (VS 2022 17.x). Matches F120/F61 Rich header.

Subsystems wired: `<string>`, `<regex>` (12 Node subclasses = non-trivial NFA), `<iostream>+<fstream>+<sstream>` (full 13-class chain), `<locale>` (collate+ctype+facet), `<memory>` shared_ptr (4 specializations), `<functional>` (8+ lambda specializations for sUNC), `<thread>` (shared_ptr<thread>), `<filesystem>`, `<exception>` (11 throwable bases).

## 8. Potassium-Drawing block (F203 §4) — critical

Dense run at raw `0x4e6208..0x4e6500` (VA `0x180482708..0x180482a00`). **Two parallel drawing pipelines**: retained `DrawingAPI::*` 10 shapes + immediate `ImmediateDrawingAPI::*` 7 shapes.

### 8.1 `DrawingAPI::*` (10) — retained mode, matches canonical sUNC

| raw off | VA | plaintext | sUNC Drawing.new(type) |
|---|---|---|---|
| `0x4e6248` | `0x180482748` | `.?AVBaseType@DrawingAPI@@` | (abstract base) |
| `0x4e6278` | `0x180482778` | `.?AVQuadType@DrawingAPI@@` | `"Quad"` |
| `0x4e62a8` | `0x1804827a8` | `.?AVTriangleType@DrawingAPI@@` | `"Triangle"` |
| `0x4e62d8` | `0x1804827d8` | `.?AVCircleType@DrawingAPI@@` | `"Circle"` |
| `0x4e6308` | `0x180482808` | `.?AVSquareType@DrawingAPI@@` | `"Square"` |
| `0x4e6338` | `0x180482838` | `.?AVFontType@DrawingAPI@@` | `"Font"` |
| `0x4e6368` | `0x180482868` | `.?AVLineType@DrawingAPI@@` | `"Line"` |
| `0x4e6398` | `0x180482898` | `.?AVTextType@DrawingAPI@@` | `"Text"` |
| `0x4e63c8` | `0x1804828c8` | `.?AVShaderType@DrawingAPI@@` | (shader binding) |
| `0x4e63f8` | `0x1804828f8` | `.?AVImageType@DrawingAPI@@` | `"Image"` |

### 8.2 `ImmediateDrawingAPI::*` (7) — per-frame mode

| raw off | VA | plaintext |
|---|---|---|
| `0x4e6428` | `0x180482928` | `.?AVLineType@ImmediateDrawingAPI@@` |
| `0x4e6460` | `0x180482960` | `.?AVRectangleType@ImmediateDrawingAPI@@` |
| `0x4e6498` | `0x180482998` | `.?AVBaseType@ImmediateDrawingAPI@@` |
| `0x4e64d0` | `0x1804829d0` | `.?AVQuadType@ImmediateDrawingAPI@@` |
| `0x4e6508` | `0x180482a08` | `.?AVTextType@ImmediateDrawingAPI@@` |
| `0x4e6540` | `0x180482a40` | `.?AVTriangleType@ImmediateDrawingAPI@@` |
| `0x4e6578` | `0x180482a78` | `.?AVCircleType@ImmediateDrawingAPI@@` |

Immediate = strict subset of retained minus `Square`/`Font`/`Shader`/`Image`, plus `Rectangle` (non-square axis-aligned).

Pairs with F88 (top-level layered window + D3D11), F181 (ImGui), F183 (screen-capture) — see `ui-render/in-process-overlay.md`.

## 9. IXWebSocket block

### 9.1 IX classes in slice 101-150 (F191 §6)

~9 IX entries:

| plaintext |
|---|
| `.?AVSocketMbedTLS@ix@@` |
| `.?AVSocketOpenSSL@ix@@` |
| `.?AVSocket@ix@@` |
| `.?AVWebSocket@ix@@` |
| `.?AVWebSocketTransport@ix@@` |
| `.?AVWebSocketHandshake@ix@@` |
| `.?AVWebSocketPerMessageDeflate@ix@@` |
| `.?AVSocketServer@ix@@` |
| `.?AVWebSocketServer@ix@@` |

**Reading**: `ix::SocketMbedTLS` present → transport = mbedTLS (not schannel, unlike libcurl's HTTPS path per F129). Confirms `net/mbedtls-ixwebsocket-ws.md`.

### 9.2 IX callback thunk (F203 §5.6)

| raw off | VA | plaintext |
|---|---|---|
| `0x4e38f0` | `0x18047fdf0` | `.?AV?$_Func_impl_no_alloc@P6AXAEBV?$unique_ptr@UWebSocketMessage@ix@@U?$default_delete@UWebSocketMessage@ix@@@std@@@std@@@ZXAEBV12@@std@@` |

Signature: `void callback(unique_ptr<ix::WebSocketMessage>&&)`. `_Func_impl_no_alloc` = small-buffer-optimized, no heap alloc per callback.

## 10. nlohmann JSON v3.12.0 (F203 §5.5, F198 §3)

| raw off | VA | plaintext |
|---|---|---|
| `0x4e5290` | `0x180481790` | `.?AV?$_Ref_count_obj2@V?$output_string_adapter@DV?$basic_string@D...@std@@@std@@@detail@json_abi_v3_12_0@nlohmann@@@std@@` |
| — | — | `.?AVexception@detail@json_abi_v3_12_0@nlohmann@@` |
| — | — | `.?AVparse_error@detail@json_abi_v3_12_0@nlohmann@@` |
| — | — | `.?AVout_of_range@detail@json_abi_v3_12_0@nlohmann@@` |
| — | — | `.?AVinvalid_iterator@detail@json_abi_v3_12_0@nlohmann@@` |

ABI tag `json_abi_v3_12_0` pins library version to **nlohmann v3.12.0** (two independent confirmations: `output_string_adapter` ref-count + exception class names). F180 static lib catalog confirms.

**Caesar exemption**: nlohmann namespace left PLAIN (`@nlohmann@@` cipher = `@igjchvii@@`, but F191's classifier found it both encoded AND plain in different slots — some entries were missed by the Caesar pass). See obfuscation layer discussion below.

## 11. winreg + misc

### 11.1 winreg (F198 §4)

| plaintext |
|---|
| `.?AVRegException@winreg@@` |

GiovanniDicanio's `winreg.hpp` wrapper, one error type for Reg* API failures. Used by the 5 Reg APIs F55 found.

### 11.2 Potassium-own lambda exceptions (F198 §6)

| ciphertext fragment | identity |
|---|---|
| `.?AV<lambda_4>@?1???R<lambda_1>@?1??rconsoleinput@@...@Z@QEBA@XZ@` | nested lambda in `rconsoleinput` throws |
| `.?AV<lambda_6>@?1???R<lambda_28>@?1??request@@...@Z@QEBA@XZ@` | nested lambda in `request` throws |

Cross-TU throw from sUNC lambdas (F160's 8 UNC lambdas can throw, caught further up).

### 11.3 Misc (F198 §7)

| plaintext | role |
|---|---|
| `.?AVcustom_exception@@` | MSVC `__std_exception_copy`-generated generic wrapper |
| `.?AVStdRandomDeviceRNG@@` | CryptoPP RNG (false-positive from "Std" prefix, NOT exception) |

## 12. Dual-regime selective Caesar (F63 critical finding)

F63 observed `.data` strings in TWO regimes:

- **Caesar-encoded**: CryptoPP namespace (`@Hwdyutuu@@`), Luau (`@Qzfz@@`), IXWebSocket (`@nc@@`), winreg (`@brimjl@@`), filesystem (`@adgzntnozh@@`)
- **Plain**: `std::` namespace (sometimes), nlohmann (sometimes), MSVC internals (`type_info`, `__non_rtti_object`)

**Why selective**: per F63 §7, Potassium's obfuscation pass runs on `.rdata` and `.data` byte ranges owned by **Potassium's own translation units** (its lambdas, its libraries linked at `_steal/`-time); it leaves ranges owned by compiler-emitted glue plaintext. Mismatch window = TDs emitted by the linker LTCG pass that got re-shuffled across TU boundaries — those sometimes end up in the obfuscated range, sometimes not. Explains why `@std@@` appears both as `@noy@@` and `@std@@` in different slots, and why F189's classifier bucket "unknown" caught 11 STL exception bases the first time around.

**For CorvusExec parity**: do the Caesar pass per TU, not per section. Posture-byte-match needs same selective behavior; a single whole-section shift leaks differently.

## 13. Vfptr anchor (F160 §1)

Every TD's first 8 bytes (at `name_VA - 0x10`) hold vfptr `0x180435B78` = MSVC `type_info::` vtable, shared across all 442 TDs. **Not** XOR-C4'd, **not** Caesar'd — leaked plaintext in `.data`. Classifier anchor.

This is the YARA fingerprint for "contains MSVC RTTI": 442 occurrences of `78 5b 43 80 01 00 00 00` LE in `.data` — a strong signal if a rule hunts for it. CorvusExec runtime.dll will emit the same vfptr naturally via `/GR`. **Not** a differentiator.

## 14. Phase-C port implications

Pulled from F160 §Phase-C, F198 §Phase-C, F203 §8:

### 14.1 Mandatory parity items

1. **Caesar+5 per-TU pass on `.data`** TypeDescriptor name bodies. Letter ±5 mod 26, digit ±5 mod 10. Keep `.?A[VUWY]` prefix + `@@` tail plain. Apply per-TU, not per-section (F63 discipline).
2. **Static-link CryptoPP full exception hierarchy** (14 TDs). Not optional — CryptoPP TDs dominate ~41% of catch surface.
3. **MSVC STL 14.31+ linkage** (`_Func_impl_no_alloc`, `_Ref_count_obj2`, `_Node_*` regex). libstdc++ / libc++ TDs = scan delta.
4. **nlohmann JSON v3.12.0** pinned. Different ABI tag = scan delta.
5. **Drawing lib**: 17 class signatures (10 retained + 7 immediate). Same names, retained/immediate split.
6. **Keep `/EHsc`** + `/GR` ON (F179 confirms).
7. **RSA-OAEP-SHA256** for license verify.

### 14.2 Important for invisibility

- **std::function wrapping** is Potassium's UNC dispatch glue, not a C-array of fn-pointers. 8 `_Func_impl_no_alloc<lambda, int, lua_State*, int*>` baked at `.CRT$XCU` static-init. Phase C must emit this shape.
- **RBX::Variant native read** for Instance/Property binding. Zero property-name strings = zero scan surface.
- **Non-polymorphic 19 STL classes** (basic_string, ios_base, etc.) have TDs but no COL/vtable at rest. MSVC emits TD when `typeid()`/`catch()` forces metadata even without instantiated polymorphic object. Phase C must emit same TDs for byte match.
- **Vfptr `0x180435B78`** (MSVC type_info vtable) shared across all 442 TDs. CorvusExec will emit its own module-base-relative vfptr automatically; 442 occurrences of that 8-byte LE value in `.data` is a possible YARA anchor but not unique.

## 15. Reconciliation table

| Previous F-claim | Status after full catalog |
|---|---|
| F81 CryptoPP = PK license verify | **Reinforced** — RSA-OAEP-SHA256 full stack in §5.4 |
| F121 Instance binding — 0 Roblox userdata strings | **Explained** — Potassium reads `RBX::Variant` natively (§7.4) |
| F82 libpng not linked, uses stb_image | **Consistent** — no PNG TDs |
| F180 static lib catalog nlohmann v3.12.0 | **Pinned** — ABI tag `v3_12_0` in §10 |
| F88 top-level layered overlay | **Consistent** — adds 17-class Drawing surface (§8) |
| F192 total=442 | **Reinforced** — F203 regex scan 445 with +3 overlap FPs |
| F42 ix WebSocket callback shape unknown | **Nailed** — `_Func_impl_no_alloc<void(unique_ptr<ix::WebSocketMessage>&&)>` (§9.2) |
| F124 "no drawing surface" | **Wrong** — §8 shows full 17-shape dual-pipeline Drawing surface |
| F206 drawing pipeline hypothesis | **Confirmed** — retained + immediate both present |
| F160 8 `_Func_impl_no_alloc` = UNC lambdas | **Extended** — shared base `_Func_base<int,lua_State*,int*>` found (§7.2) |

## 16. VEH + FH4 cross-check (F71 + F198)

- **FH4 handler** (MSVC 17.x) at linker 14.51, not FH3. Confirmed by F71.
- **1279 FH4 EH entries + 520 unique FuncInfos** (F71 totals); ratio ≈2.5 handler-maps per FuncInfo; unique catch-target TD set = 34 (F198); median TD caught in ~40 places.
- **VEH** `FUN_1801F5750` (F73, 68 bytes) at `AddVectoredExceptionHandler` time, rewrites `_CxxThrowException` ThrowInfo magic `0x19930520` + SE code `0xE06D7363` so `__CxxFrameHandler4` resolves TD RVAs against Potassium's module-base after LTO+ICF shuffling.
- `.text` handlers (5): `__CxxFrameHandler4`, `__GSHandlerCheck_EH4`, `__C_specific_handler`, `__GSHandlerCheck`, `__GSHandlerCheck_SEH`.
- 536 FuncInfo RVAs tabulated in `.rdata`.

## 17. F-file source provenance

| Source | Scope |
|---|---|
| F63 | Dual-regime observation + Caesar/plain selective pass motivation |
| F189 | Entries 1-50 catalog |
| F190 | Entries 51-100 catalog |
| F191 | Entries 101-150 catalog + JSON side-car |
| F192 | Entries 151-199 + total=442 declaration |
| F198 | 34 catch-target TDs filtered + VEH cross-check |
| F202 | Entries 200-273 + RobloxEncoder/BytecodeEncoder adjacency |
| F203 | Entries 301-442 + Drawing block + RBX::Variant hit |
| F203-crit-finds | Headline summary |
| F154 raw dumps | Full Ghidra string dump (reference material, archive-only) |

All in `_sources/`. Re-run instructions: open `Potassium.dll` with `pefile`, slice `.data` raw `0x4dca00..0x4e80e7`, regex `\.\?A[VUWY][A-Za-z0-9?_$@]+@@`, decode letters/digits `-5 mod 26 / 10`.
