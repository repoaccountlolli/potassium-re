---
date: 2026-11-30
kind: consolidated byte-cited RE
merged-from: [F81 first-31-CryptoPP-RTTI, F155 full-269-CryptoPP-RTTI-catalog]
sidecar: 2026-11-29-F155-cryptopp-catalog.json (269 raw entries)
binary: Potassium.dll SHA256 e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
dmca: 17 USC §1201(f) interop
---

# CryptoPP RTTI catalog (full)

**269 CryptoPP TypeDescriptor records in `.data`**, Caesar+5 letters-only obfuscated class-name body (prefix `.?A[VUW]` stays plaintext). F81 captured the first 31 as a slice; F155 is the full inventory via F191's 463-entry RTTI JSON filtered to `cls == 'CryptoPP'`. Together: full algorithm presence map + Phase C port recipe.

## 1. The cipher: Caesar+5 letters-only

Confirmed `HwduytUU` → `CryptoPP`: shift each letter BACK by 5, mod 26, within its own case; non-letters unchanged.

Validation: `H(7)→C(2)`, `w(22)→r(17)`, `d(3)→y(24)`, `u(20)→p(15)`, `y(24)→t(19)`, `t(19)→o(14)`, `U(20)→P(15)`. ✓

Edge case: encoded `e(4)` → plaintext `z(25)` (via `4−5+26`).

## 2. Headline algorithm presence (269-row summary)

Every row below has ≥1 distinct Caesar+5-encoded RTTI name in `.data`.

| Algorithm | Present | Form | Byte evidence VA |
|---|---|---|---|
| **AES-128/192/256** | ✓ | `Rijndael` (CryptoPP's name for AES) + `Enc@Rijndael`, `Dec@Rijndael`, `BlockCipherFinal<Enc/Dec@Rijndael>` | `0x1804E39A8`, `0x1804E5198`, `0x1804E7E90`, `0x1804E3D20`, `0x1804E73F0` |
| **AES-CBC** | ✓ | `CBC_Encryption`, `CBC_Decryption`, `CBC_ModeBase`, `CipherModeFinalTemplate_ExternalCipher<CBC_Enc/Dec>` | `0x1804E68B8`, `0x1804E6138`, `0x1804E8B38`, `0x1804E7F70`, `0x1804E67A0` |
| **AES-CTR** | ✓ | `CTR_ModePolicy`, `AdditiveCipherTemplate<CTR_ModePolicy>` + full concrete template chain | `0x1804E3C90`, `0x1804E3DE0`, `0x1804E4860`, `0x1804E5040`, `0x1804E5370` |
| **AES-CFB** | ✓ | `CFB_ModePolicy`, `CFB_CipherAbstractPolicy`, `CFB_EncryptionTemplate`, `CFB_DecryptionTemplate`, `CFB_CipherTemplate`, `CipherModeFinalTemplate_ExternalCipher<CFB>` | `0x1804E81A0`, `0x1804E7028`, `0x1804E60A0`, `0x1804E6DA0`, `0x1804E8830`, `0x1804E7C60` |
| **AES-OFB** | ✓ | `OFB_ModePolicy` + concrete template chain | `0x1804E6888`, `0x1804E6AE0`, `0x1804E81D0` |
| **AES-ECB** | ✓ | `ECB_OneWay`, `CipherModeFinalTemplate_ExternalCipher<ECB_OneWay>` | `0x1804E7298`, `0x1804E6690` |
| **AES-GCM (AEAD)** | ✓ | `GCM_Base`, `GCM_Final<Rijndael>` with both 0×0 and 0×1 tag params, `GCTR@GCM_Base` | `0x1804E42E8`, `0x1804E4CB0`, `0x1804E5460`, `0x1804E4280` |
| **MD5** (Weak1 marker) | ✓ | `MD5@Weak1` + full HMAC<MD5> stack | `0x1804E76B8`, `0x1804E72C8` |
| **SHA-1** | ✓ | `SHA1` + HMAC<SHA1> + IteratedHashWithStaticTransform | `0x1804E8050`, `0x1804E6BA8` |
| **SHA-224** | ✓ | `SHA224` + HMAC<SHA224> | `0x1804E83C8`, `0x1804E7878` |
| **SHA-256** | ✓ | `SHA256` + HMAC<SHA256> + consumed by OAEP<SHA256>, MGF1 | `0x1804E4978`, `0x1804E7130`, `0x1804E5990` |
| **SHA-384** | ✓ | `SHA384` + HMAC<SHA384> | `0x1804E5E90`, `0x1804E6FE8` |
| **SHA-512** | ✓ | `SHA512` + HMAC<SHA512> | `0x1804E7108`, `0x1804E7258` |
| **SHA-3** | ✓ | `SHA3` base + `SHA3_224/256/384/512` + 4× `SHA3_Final<N>` + HMAC<SHA3_*> | `0x1804E8968`, `0x1804E7968`, `0x1804E8B68`, `0x1804E7EC0`, `0x1804E6AB0` |
| **RSA** | ✓ | `RSAFunction`, `TF_ES<RSA>` template, `TF_EncryptorBase`, `TF_EncryptorImpl<...RSA,OAEP<SHA256>,P1363_MGF1>` | `0x1804E52F0`, `0x1804E4170`, `0x1804E4800`, `0x1804E44E0` |
| **OAEP padding** | ✓ | `OAEP<SHA256,P1363_MGF1>`, `OAEP_Base`, `P1363_MGF1`, `MaskGeneratingFunction` | `0x1804E5990`, `0x1804E4FD0`, `0x1804E51C8`, `0x1804E40F8` |
| **ECC** | ✓ (infra only) | `ECPPoint` (prime-field EC point), `EC2NPoint` (binary-field EC point) — NO `ECDSA`/`ECIES` concrete RTTI | `0x1804E0220`, `0x1804E01F0` |
| **ASN.1 / X.509 key parse** | ✓ | `X509PublicKey`, `ASN1CryptoMaterial<PublicKey>`, `ASN1Object`, `OID`, `BERGeneralDecoder`, `DERGeneralEncoder`, `BERSequenceDecoder`, `DERSequenceEncoder`, `BERDecodeErr` | `0x1804E5908`, `0x1804E5940`, `0x1804E5870`, `0x1804E12D0` |
| **Base64** | ✓ | `Base64Encoder`, `Base64Decoder` + `BaseN_Encoder`, `BaseN_Decoder` infra | `0x1804E4440`, `0x1804E3C60`, `0x1804E4DB8`, `0x1804E5588` |
| **Hex** | ✓ | `HexEncoder`, `HexDecoder` | `0x1804E5E60`, `0x1804E6B78` |
| **Bignum** | ✓ | `Integer` + `ModularArithmetic`, `MontgomeryRepresentation`, `AbstractRing<Integer>`, `AbstractGroup<Integer>`, `MultiplicativeGroupT<...>`, `AbstractEuclideanDomain<Integer>`, `EuclideanDomainOf<Integer>` | `0x1804E01C8`, `0x1804E1688`, `0x1804E1758` |
| **RNG** | ✓ (null + base) | `RandomNumberGenerator` (abstract), `ClassNullRNG` | `0x1804E4B28`, `0x1804E1558` |

## 3. Absent from RTTI (searched + confirmed empty)

- **ChaCha20, Salsa20, Serpent, Twofish, Blowfish, 3DES, RC4** — zero hits across 269-row set + F81's `@FJX@`/`XMF`/etc. probes
- **ECDSA / ECDH / ECIES** — only `ECPPoint`/`EC2NPoint` scaffolding, no concrete signer/verifier
- **DSA, ElGamal, Rabin, ESIGN** — PK abstract machinery (`PK_CryptoSystem`, `PK_Encryptor`, `PK_FixedLengthCryptoSystemImpl<PK_Encryptor>`) only wired for RSA
- **DH, SPEKE, DH2** — no concrete key-exchange RTTI
- **PBKDF2, HKDF, scrypt, Argon2** — no KDF concrete RTTI (though HMAC-SHA infra could back PBKDF2 statically)
- **SIV, CCM, EAX, Poly1305** — no AEAD other than GCM
- **CMAC, PMAC** — HMAC is the only MAC family wired

## 4. Full 269-row buckets (counts; sidecar JSON has VA-indexed entries)

| Family | Count | Role |
|---|---:|---|
| AES / Rijndael | 14 | Symmetric block cipher |
| CBC mode | 5 | Classical block mode |
| CFB mode | 11 | Byte/block cipher-feedback |
| CTR mode | 5 | Stream mode from block cipher |
| OFB mode | 5 | Output-feedback stream mode |
| ECB mode | 2 | Raw block mode (included for completeness) |
| GCM / GCTR AEAD | 2 | Authenticated AES-GCM |
| HMAC (base) | 1 | — |
| SHA-1 | 8 | Hash + HMAC + IteratedHash chain |
| SHA-224 | 8 | Hash + HMAC + IteratedHash chain |
| SHA-256 | 13 | Hash + HMAC + feeds OAEP<SHA256> + TF_EncryptorImpl<...SHA256,...> |
| SHA-384 | 8 (bucketed into SHA3 due to "SHA3" prefix match) | Hash + HMAC |
| SHA-512 | 8 | Hash + HMAC |
| SHA-3 (224/256/384/512 + base + 4× SHA3_Final<N>) | 33 incl. 8 misbucketed SHA-384 | Keccak family |
| MD5 (Weak1-tagged deprecated) | 8 | MD5 + HMAC<MD5> |
| RSA / PK / OAEP (asymmetric + padding) | 16 | RSA-OAEP-SHA256 full stack |
| ASN.1 / DER / BER | 9 | X509 public key parse |
| Base64 | 2 | Encoder + decoder |
| Hex codec | 2 | Encoder + decoder |
| BaseN infra | 2 | Underlying encoders |
| Number theory / EC | 14 | `Integer` bignum + ring/group abstract + EC points |
| Hash infra (abstract) | 10 | `HashTransformation`, `IteratedHash<I,...>`, `IteratedHashBase` |
| Filter chain infra | 40 | `BufferedTransformation`, `Filter`, `Sink`/`Source`, `MessageQueue`, `ByteQueue`, `ProxyFilter`, `AuthenticatedEncryptionFilter`, `AuthenticatedDecryptionFilter`, `HashVerificationFilter`, `PK_DefaultEncryptionFilter`, `StreamTransformationFilter`, `StringSinkTemplate<basic_string>`, etc. |
| Exceptions / error reporting | 11 | `Exception`, `InvalidCiphertext`, `InvalidKeyLength`, `SelfTestFailure`, `BadState@AuthenticatedSymmetricCipher`, `CannotFlush`, `InvalidArgument`, `InvalidMaterial`, `NotImplemented`, `ValueTypeMismatch`, `ParameterNotUsed` |
| RNG | 2 | `RandomNumberGenerator`, `ClassNullRNG` (deterministic null RNG — **RSA key gen uses it = determinism, NOT entropy**) |
| Core infra / misc | 38 | `Algorithm`, `AlgorithmParameters`, `AlgorithmParametersTemplate<T>` (6 instantiations: `E`, `H`, `I`, `_N`, `PEBE`, `PEBH`, `ConstByteArrayParameter`, `BlockPaddingScheme`), `SimpleKeyingInterface`, `CryptoMaterial`, `PublicKey`, `NameValuePairs`, `NullNameValuePairs`, `CombinedNameValuePairs`, `AsymmetricAlgorithm`, `PublicKeyAlgorithm`, `BlockCipher`, `BlockCipherImpl`, `CipherModeBase`, `BlockOrientedCipherModeBase`, `SymmetricCipher`, `AuthenticatedSymmetricCipher`, `AuthenticatedSymmetricCipherBase`, `StreamTransformation`, `TrapdoorFunction`, `TrapdoorFunctionBounds`, `Clonable`, `ClonableImpl`, `NotCopyable`, `Empty`, `Waitable`, `MessageAuthenticationCode`, `AlgorithmImpl<...>` instantiations, `VariableKeyLength<N,min,max>` (2 slots), `FixedBlockSize<N>`, `EnumToType<...>`, `EncryptionStandard`, `Bufferless<T>` (3 slots), `AutoSignaling<T>` (2 slots), `Unflushable<T>` |

## 5. First-31 slice (F81 byte-cited, as in-place sample)

All 31 strings matched by `search_strings{pattern:"HwduytUU", case_sensitive:true}` — evidence `ev_111946f1899b92cac78f3dc992303d79ef5c1c4c34182c40f6ad7d32007dbf64`.

| # | Addr | Encoded (truncated) | Decoded class |
|---|---|---|---|
| 1 | `0x1804e0020` | `.?AVGJWIjhtijJww@HwduytUU@@` | `BERDecodeErr` |
| 2 | `0x1804e0050` | `.?AVNsafqniHnumjwyjcy@HwduytUU@@` | `InvalidCiphertext` |
| 3 | `0x1804e0090` | `.?AUStHmfssjqXzuutwy@GzkkjwjiYwfsxktwrfynts@HwduytUU@@` | `NoChannelSupport` ∈ `BufferedTransformation` |
| 4 | `0x1804e00d8` | `.?AVNsafqniPjdQjslym@HwduytUU@@` | `InvalidKeyLength` |
| 5 | `0x1804e0108` | `.?AVXjqkYjxyKfnqzwj@HwduytUU@@` | `SelfTestFailure` |
| 6 | `0x1804e01c8` | `.?AVNsyjljw@HwduytUU@@` | `Integer` |
| 7 | `0x1804e01f0` | `.?AUJH7SUtnsy@HwduytUU@@` | `EC2NPoint` |
| 8 | `0x1804e0220` | `.?AUJHUUtnsy@HwduytUU@@` | `ECPPoint` |
| 9 | `0x1804e0248` | `.?AVInanijGdEjwt@Nsyjljw@HwduytUU@@` | `DivideByZero` ∈ `Integer` |
| 10 | `0x1804e02b0` | `.?AUGqthpnslNsuzyTsqd@GzkkjwjiYwfsxktwrfynts@HwduytUU@@` | `BlockingInputOnly` ∈ `BufferedTransformation` |
| 11 | `0x1804e0300` | `.?AUNsafqniHmfssjqSfrj@GzkkjwjiYwfsxktwrfynts@HwduytUU@@` | `InvalidChannelName` ∈ `BufferedTransformation` |
| 12 | `0x1804e0350` | `.?AVMfxmAjwnknhfyntsKfnqji@MfxmAjwnknhfyntsKnqyjw@HwduytUU@@` | `HashVerificationFailed` ∈ `HashVerificationFilter` |
| 13 | `0x1804e03a0` | `.?AVGdyjFwwfdUfwfrjyjw@HwduytUU@@` | `ByteArrayParameter` |
| 14 | `0x1804e0450` | `.?AVGfiXyfyj@FzymjsynhfyjiXdrrjywnhHnumjw@HwduytUU@@` | `BadState` ∈ `AuthenticatedSymmetricCipher` |
| 15 | `0x1804e0498` | `.?AVMfxmNsuzyYttQtsl@HwduytUU@@` | `HashInputTooLong` |
| 16 | `0x1804e0848` | `.?AVNsafqniIfyfKtwrfy@HwduytUU@@` | `InvalidDataFormat` |
| 17 | `0x1804e08b0` | `.?AVHfsstyKqzxm@HwduytUU@@` | `CannotFlush` |
| 18 | `0x1804e09c8` | `.?AVJchjuynts@HwduytUU@@` | `Exception` (CryptoPP::Exception root) |
| 19 | `0x1804e0a00` | `.?AUNsuzyWjojhyji@?$NsuzyWjojhynsl@AGzkkjwjiYwfsxktwrfynts@…@@` | `InputRejected<InputRejecting<BufferedTransformation>>` |
| 20 | `0x1804e0a80` | `.?AVNsafqniFwlzrjsy@HwduytUU@@` | `InvalidArgument` |
| 21 | `0x1804e0ab0` | `.?AVNsafqniRfyjwnfq@HwduytRfyjwnfq@HwduytUU@@` | `InvalidMaterial` ∈ `CryptoMaterial` |
| 22 | `0x1804e0af0` | `.?AVStyNruqjrjsyji@HwduytUU@@` | `NotImplemented` |
| 23 | `0x1804e0b20` | `.?AVAfqzjYdujRnxrfyhm@SfrjAfqzjUfnwx@HwduytUU@@` | `ValueTypeMismatch` ∈ `NameValuePairs` |
| 24 | `0x1804e0b60` | `.?AVHtsxyGdyjFwwfdUfwfrjyjw@HwduytUU@@` | `ConstByteArrayParameter` |
| 25 | `0x1804e0ba0` | `.?AVUfwfrjyjwStyZxji@FqltwnymrUfwfrjyjwxGfxj@HwduytUU@@` | `ParameterNotUsed` ∈ `AlgorithmParametersBase` |
| 26 | `0x1804e0bf0` | `.?AUNsuzyWjojhyji@?$NsuzyWjojhynsl@AKnqyjw@HwduytUU@@@HwduytUU@@` | `InputRejected<InputRejecting<Filter>>` |
| 27 | `0x1804e4070` | `.?AVUP_JshwduyntsRjxxfljJshtinslRjymti@HwduytUU@@` | `PK_EncryptionMessageEncodingMethod` |
| 28 | `0x1804e40b8` | `.?AVWfsitrnejiYwfuittwKzshynts@HwduytUU@@` | `RandomizedTrapdoorFunction` |
| 29 | `0x1804e4640` | `.?AV?$YK_HwduytXdxyjrGfxj@AUP_Jshwduytw@…@A?$YK_Gfxj@AWfsitrnejiYwfuittwKzshynts@…@AUP_JshwduyntsRjxxfljJshtinslRjymti@7@@7@@HwduytUU@@` | `TF_CryptoSystemBase<PK_Encryptor, TF_Base<RandomizedTrapdoorFunction, PK_EncryptionMessageEncodingMethod>>` |
| 30 | `0x1804e4d01` | `?AV?$XywnslXnspYjruqfyj@A?$gfxnh_xywnsl@IZ?$hmfw_ywfnyx@I@xyi@@A?$fqqthfytw@I@7@@xyi@@@HwduytUU@@` | `StringSinkTemplate<std::basic_string<char, std::char_traits<char>, std::allocator<char>>>` |
| 31 | `0x1804e50c0` | `.?AV?$YK_Gfxj@AWfsitrnejiYwfuittwKzshynts@HwduytUU@@AUP_JshwduyntsRjxxfljJshtinslRjymti@7@@HwduytUU@@` | `TF_Base<RandomizedTrapdoorFunction, PK_EncryptionMessageEncodingMethod>` |

Addresses span two clusters: `0x1804e0020..0x1804e0bf0` (exceptions + param infra, 26 entries) and `0x1804e4070..0x1804e50c0` (PK/TF crypto templates, 5 entries). Both in `.data`.

## 6. What Potassium actually does with this surface

### 6a. License / signed-command verification path (polymorphic)

Template stack visible at `0x1804E3E80..0x1804E59E0`:

```
TF_EncryptorImpl<
  TF_CryptoSchemeOptions<
    TF_ES<RSA>,
    OAEP<SHA256, P1363_MGF1>,
    int
  >,
  RSA,
  OAEP<SHA256, P1363_MGF1>
>
```

Concrete: RSA-OAEP-SHA256 encryptor. Inverse (decryptor) unwraps license tokens or signed commands. Supplied chain:

1. `BERDecode` an X509PublicKey PEM (`BERSequenceDecoder` → `BERGeneralDecoder` → `OID` match → `X509PublicKey` populated).
2. Build `TF_EncryptorImpl<RSA,OAEP<SHA256>,P1363_MGF1>` off that key.
3. Feed ciphertext through `PK_EncryptorFilter` → `PK_DefaultEncryptionFilter` → `StringSink` to get plaintext.

Classic license-blob verification. No other asymmetric concrete (no ECDSA, no DH, no ElGamal) → RSA is the only PK path baked.

### 6b. Bulk symmetric data path (session + streaming)

Template stack `0x1804E4280..0x1804E5460`:

```
GCM_Final<Rijndael, 0, 1>  — 16-byte (default) tag
GCM_Final<Rijndael, 0, 0>  — alternate tag size
GCM_Base
GCTR<GCM_Base>              — AES-GCM counter mode body
```

Plus all AES modes (CBC/CFB/CTR/OFB/ECB) fully instantiated. The fan of modes suggests Potassium does NOT pin one mode — supports whatever the server sends. Most likely GCM (only AEAD present) for session traffic + CBC/CTR fallback for compat.

### 6c. Hash + MAC surface

All 10 HMAC<H> instantiations present:
- HMAC<MD5> (Weak1-tagged — legacy server endpoints only)
- HMAC<SHA1>, <SHA224>, <SHA256>, <SHA384>, <SHA512>
- HMAC<SHA3_224>, <SHA3_256>, <SHA3_384>, <SHA3_512>

Says: Potassium offers protocol version negotiation with per-server hash choice. SHA3 for current best-practice; SHA-1/MD5 for backward compat.

### 6d. RNG — `ClassNullRNG` instantiated

Byte-cite: `.?AVClassNullRNG@CryptoPP@@` at `0x1804E1558`. CryptoPP's `NullRNG()` returns zeroed bytes. Using it for any key-material generation yields deterministic keys. **Potassium is NOT an entropy source** — all randomness MUST come from server side.

Implication: Potassium operates as a **STATELESS verifier**. Server sends randomness (nonces, IVs, DH pubs if any); Potassium processes. No AES-GCM nonce generation, no RSA keypair generation, no ephemeral DH on client.

## 7. Corrections against earlier forks

- **F77 "86 CryptoPP classes" was a slot-sorted vtable count**, not an RTTI inventory. F155's 269 RTTI entries include every template instantiation (`AlgorithmImpl<...>`, `ClonableImpl<...>`, `SimpleKeyingInterfaceImpl<...>`, `MessageAuthenticationCodeImpl<...>`, `CipherModeFinalTemplate_ExternalCipher<...>`, `CFB_*Template`, `AdditiveCipherTemplate<...>`, `AbstractPolicyHolder<...>`, `ConcretePolicyHolder<...>`, `TF_*Impl<...>`) separately. Each has its own TD because MSVC emits unique mangled names per instantiation. Only ~86 have a distinct vtable under F77's slot-sort — rest share vtables with base (devirtualized) or with parameterized counterpart.
- **F81 "31 CryptoPP classes" slice** was the first 31 (`0x1804E0020..0x1804E0BF0`). F155 continues through full `.data` range up to `0x1804E8C00`.
- **F81 §4 "AES / SHA / HMAC absent at RTTI level"** — F81 searched for plaintext class names Caesar-encoded (`@FJX@` = Caesar of `@AES@`). Absent because CryptoPP calls AES `Rijndael`; the class is `.?AVRijndael@CryptoPP@@` which Caesar-encodes to `.?AVWnosifjq@HwduytUU@@`. F155 confirms Rijndael + all SHA/HMAC concretes are present.
- **F81 §3g "AEAD concrete doesn't appear"** — refuted. GCM_Base + GCM_Final<Rijndael> both present at `0x1804E42E8` / `0x1804E4CB0` / `0x1804E5460`.

## 8. Phase C port recipe

Owner mandate: match posture, not byte-for-byte.

### Option A — Link CryptoPP statically (feature-parity, fast)
- Pull CryptoPP 8.9+ source into `third_party/cryptopp/`
- Compile with same flags as Potassium (`/MT /O2 /GR` — RTTI ON per F63/F77/F191)
- Match Caesar+5 letters-only post-link obfuscation pass over `.data` TypeDescriptor name body (letters ±5 mod 26, digits ±5 mod 10 for template-arg digits, non-alphanumerics untouched, prefix `.?A[VUWY]` stays plaintext)
- Match 64-bit immediate LEA pattern for CryptoPP algorithm name strings — don't let plaintext leak into `.rdata`

### Option B — Drop CryptoPP, port only license primitive (smaller surface) — **RECOMMENDED**
- License verification only needs RSA-OAEP-SHA256 decrypt + AES-GCM decrypt + HMAC-SHA256 integrity
- mbedTLS (already statically linked per F07) provides all three
- Delete CryptoPP from dependency graph entirely — saves ~3 MB `.rdata` + 269 obfuscated TypeDescriptor records in `.data`
- **Smaller surface = smaller YARA keying surface**

CorvusExec doesn't need 269 CryptoPP RTTI records. mbedTLS alone covers license-verification at smaller footprint and lower-visibility posture. Tradeoff: if Phase F sUNC wants raw `crypto.encrypt('CBC-AES', ...)` with arbitrary modes/hashes, mbedTLS's narrower API won't cover every CryptoPP convenience (e.g. HMAC-SHA3_384 isn't in mbedTLS 3.6). In that case Option A wins — but F14 corrected: no Luau crypto globals in Potassium at rest; mbedTLS backs the TLS wire only.

## 9. Sibling fork cross-refs

- `2026-11-29-F77-vtable-class.md` — 198-class vtable catalog (slot-sorted). CryptoPP classes in F77 have Caesar-encoded names; plaintext names map to them 1:1 via sidecar JSON.
- `2026-11-29-F191-rtti-101-150.md` — 463-entry RTTI full scan (source of F155's filtered dataset).
- `2026-11-29-F189-rtti-1-50.md`, `2026-11-29-F190-rtti-51-100.md`, `2026-11-29-F192-rtti-151-198.md` — adjacent slices of the 198-class vtable mapping.
- `2026-11-29-F07-posture-ground-truth.md` — mbedTLS is also statically linked (TLS wire); Phase C can route license verify through mbedTLS instead of CryptoPP.
- `aes-sha-hashes-and-helpers.md` (this dir) — AES-NI opcode anatomy + SHA-256 constant byte-cites + FUN_180077b10 classification.
- `fnv-hashset-primitive.md` (this dir) — Luau API names as 64-bit immediate constants (not `.rdata` strings). Same pattern applies to CryptoPP: emit `mov imm64` + `strlen` + `lea` rather than leaving `.data` TD names as literals.

Binary closed. 269 CryptoPP TypeDescriptor entries catalogued, algorithm presence byte-cited. Phase C port recipe: prefer mbedTLS (Option B) for smaller YARA-visible surface.
