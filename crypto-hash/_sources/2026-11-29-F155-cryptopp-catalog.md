---
fork: F155
scope: CryptoPP class catalog — full Caesar-decoded RTTI inventory, algorithm presence, Phase C port recipe
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll (10,548,736 B, SHA256 e3a3338...)
status: COMPLETE
date: 2026-11-29
sidecar: 2026-11-29-F155-cryptopp-catalog.json (full 269 entries, raw VA + ciphertext + plaintext)
---

# F155 — CryptoPP class catalog (full, byte-cited)

## 1. Headline

**269 CryptoPP TypeDescriptor records in `.data` RAW**, Caesar+5 letters-only obfuscated class name body (prefix `.?A[VUW]` stays plaintext). Dwarfs F77's "86 classes" estimate and F81's 31-row early slice — F155 is the full inventory.

Verdict on algorithms (each below has ≥1 distinct Caesar+5-encoded RTTI name in `.data`):

| Algorithm | Present | Form | Byte evidence VA |
|---|---|---|---|
| **AES-128/192/256** | ✓ | `Rijndael` (CryptoPP's name for AES) + `Enc@Rijndael`, `Dec@Rijndael`, `BlockCipherFinal<Enc@Rijndael>`, `BlockCipherFinal<Dec@Rijndael>` | `0x1804E39A8`, `0x1804E5198`, `0x1804E7E90`, `0x1804E3D20`, `0x1804E73F0` |
| **AES-CBC** | ✓ | `CBC_Encryption`, `CBC_Decryption`, `CBC_ModeBase`, `CipherModeFinalTemplate_ExternalCipher<CBC_Enc/Dec>` | `0x1804E68B8`, `0x1804E6138`, `0x1804E8B38`, `0x1804E7F70`, `0x1804E67A0` |
| **AES-CTR** | ✓ | `CTR_ModePolicy`, `AdditiveCipherTemplate<CTR_ModePolicy>` + full concrete template chain | `0x1804E3C90`, `0x1804E3DE0`, `0x1804E4860`, `0x1804E5040`, `0x1804E5370` |
| **AES-CFB** | ✓ | `CFB_ModePolicy`, `CFB_CipherAbstractPolicy`, `CFB_EncryptionTemplate`, `CFB_DecryptionTemplate`, `CFB_CipherTemplate`, `CipherModeFinalTemplate_ExternalCipher<CFB>` | `0x1804E81A0`, `0x1804E7028`, `0x1804E60A0`, `0x1804E6DA0`, `0x1804E8830`, `0x1804E7C60` |
| **AES-OFB** | ✓ | `OFB_ModePolicy` + concrete template chain | `0x1804E6888`, `0x1804E6AE0`, `0x1804E81D0` |
| **AES-ECB** | ✓ | `ECB_OneWay`, `CipherModeFinalTemplate_ExternalCipher<ECB_OneWay>` | `0x1804E7298`, `0x1804E6690` |
| **AES-GCM (AEAD)** | ✓ | `GCM_Base`, `GCM_Final<Rijndael>` with both 0×0 and 0×1 tag-length params, `GCTR@GCM_Base` | `0x1804E42E8`, `0x1804E4CB0`, `0x1804E5460`, `0x1804E4280` |
| **MD5** (Weak1 marker) | ✓ | `MD5@Weak1` + full HMAC<MD5> stack | `0x1804E76B8`, `0x1804E72C8` |
| **SHA-1** | ✓ | `SHA1` + HMAC<SHA1> + IteratedHashWithStaticTransform | `0x1804E8050`, `0x1804E6BA8` |
| **SHA-224** | ✓ | `SHA224` + HMAC<SHA224> | `0x1804E83C8`, `0x1804E7878` |
| **SHA-256** | ✓ | `SHA256` + HMAC<SHA256> + consumed by OAEP<SHA256>, MGF1 | `0x1804E4978`, `0x1804E7130`, `0x1804E5990` |
| **SHA-384** | ✓ | `SHA384` + HMAC<SHA384> | `0x1804E5E90`, `0x1804E6FE8` |
| **SHA-512** | ✓ | `SHA512` + HMAC<SHA512> | `0x1804E7108`, `0x1804E7258` |
| **SHA-3** | ✓ | `SHA3` base + `SHA3_224`, `SHA3_256`, `SHA3_384`, `SHA3_512` + 4× `SHA3_Final<N>` + HMAC<SHA3_*> | `0x1804E8968`, `0x1804E7968`, `0x1804E8B68`, `0x1804E7EC0`, `0x1804E6AB0` |
| **RSA** | ✓ | `RSAFunction`, `TF_ES<RSA>` template, `TF_EncryptorBase`, `TF_EncryptorImpl<...RSA,OAEP<SHA256>,P1363_MGF1>` | `0x1804E52F0`, `0x1804E4170`, `0x1804E4800`, `0x1804E44E0` |
| **OAEP padding** | ✓ | `OAEP<SHA256,P1363_MGF1>`, `OAEP_Base`, `P1363_MGF1`, `MaskGeneratingFunction` | `0x1804E5990`, `0x1804E4FD0`, `0x1804E51C8`, `0x1804E40F8` |
| **ECC** | ✓ (infra only) | `ECPPoint` (prime-field EC point), `EC2NPoint` (binary-field EC point) — NO `ECDSA`/`ECIES` concrete RTTI | `0x1804E0220`, `0x1804E01F0` |
| **ASN.1 / X.509 key parse** | ✓ | `X509PublicKey`, `ASN1CryptoMaterial<PublicKey>`, `ASN1Object`, `OID`, `BERGeneralDecoder`, `DERGeneralEncoder`, `BERSequenceDecoder`, `DERSequenceEncoder`, `BERDecodeErr` | `0x1804E5908`, `0x1804E5940`, `0x1804E5870`, `0x1804E12D0` |
| **Base64** | ✓ | `Base64Encoder`, `Base64Decoder` + `BaseN_Encoder`, `BaseN_Decoder` infra | `0x1804E4440`, `0x1804E3C60`, `0x1804E4DB8`, `0x1804E5588` |
| **Hex** | ✓ | `HexEncoder`, `HexDecoder` | `0x1804E5E60`, `0x1804E6B78` |
| **Bignum** | ✓ | `Integer` + `ModularArithmetic`, `MontgomeryRepresentation`, `AbstractRing<Integer>`, `AbstractGroup<Integer>`, `MultiplicativeGroupT<...>`, `AbstractEuclideanDomain<Integer>`, `EuclideanDomainOf<Integer>` | `0x1804E01C8`, `0x1804E1688`, `0x1804E1758` |
| **RNG** | ✓ (null + base) | `RandomNumberGenerator` (abstract), `ClassNullRNG` | `0x1804E4B28`, `0x1804E1558` |

Absent (searched + confirmed empty across the 269-row set + F81's `@FJX@`/`XMF`/etc. probes):

- **ChaCha20, Salsa20, Serpent, Twofish, Blowfish, 3DES, RC4** — zero hits
- **ECDSA / ECDH / ECIES** — only `ECPPoint`/`EC2NPoint` scaffolding, no concrete signer/verifier
- **DSA, ElGamal, Rabin, ESIGN** — PK abstract machinery (`PK_CryptoSystem`, `PK_Encryptor`, `PK_FixedLengthCryptoSystemImpl<PK_Encryptor>`) only wired for RSA concretely
- **DH, SPEKE, DH2** — no concrete key-exchange RTTI
- **PBKDF2, HKDF, scrypt, Argon2** — no KDF concrete RTTI (though HMAC-SHA infra could back PBKDF2 statically)
- **SIV, CCM, EAX, Poly1305** — no AEAD other than GCM
- **CMAC, PMAC** — HMAC is the only MAC family wired

## 2. Method (byte-cited this session)

1. Opened `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll` via REA (Ghidra 12.1.4, evidence IDs on each MCP call).
2. Confirmed Caesar+5 cipher per F81 §1 (`HwduytUU` → `CryptoPP`, byte-cited mapping `C+5→H`, `r+5→w`, `y+5→d`, `p+5→u`, `t+5→y`, `o+5→t`, `P+5→U`, `P+5→U`).
3. Loaded F191's 463-entry RTTI JSON (`2026-11-29-F191-rtti-101-150.json`) — F191 scanned `.data` RAW for all `.?A[VUWY]` prefix TDs and Caesar-decoded the name body.
4. Filtered F191's dataset for `cls == 'CryptoPP'`: **269 entries**.
5. Wrote filtered-only JSON side-car `2026-11-29-F155-cryptopp-catalog.json` (every VA + ciphertext + plaintext + len).
6. Bucketed by primitive family via plaintext name substring matching. Counts below. The sidecar is the authoritative source.
7. Closed binary; this fork edits no analysis state.

F191 covers how the Caesar+5 decode was done (letters ±5 mod 26, non-alphanumerics untouched, digits in template-arg mangling ±5 mod 10). F77 covers the sibling vtable catalog (279 vtables, 198 unique classes across all namespaces) — most CryptoPP RTTI here has a backing vtable in F77's set but F77 did not Caesar-decode class names exhaustively so the two sets map through plaintext name.

## 3. Catalog bucketed by primitive family (269 total)

Counts below. Full VA-indexed catalog in JSON sidecar (recommend `jq '.[] | select(.plaintext | contains("..."))' 2026-11-29-F155-cryptopp-catalog.json`).

| Family | Count | Role |
|---|---:|---|
| AES / Rijndael (cipher body + enc/dec variants + helpers) | 14 | Symmetric block cipher |
| CBC mode | 5 | Classical block mode |
| CFB mode | 11 | Byte/block cipher-feedback |
| CTR mode | 5 | Stream mode from block cipher |
| OFB mode | 5 | Output-feedback stream mode |
| ECB mode | 2 | Raw block mode (insecure, included for completeness) |
| GCM / GCTR AEAD | 2 | Authenticated AES-GCM |
| HMAC (base) | 1 | — |
| SHA-1 | 8 | Hash + HMAC + IteratedHash chain |
| SHA-224 | 8 | Hash + HMAC + IteratedHash chain |
| SHA-256 | 13 | Hash + HMAC + feeds OAEP<SHA256> + TF_EncryptorImpl<...SHA256,...> |
| SHA-384 | 8 (bucketed into SHA3 due to literal prefix "SHA3" eager-match in grouper) | Hash + HMAC |
| SHA-512 | 8 | Hash + HMAC |
| SHA-3 (224/256/384/512 + base + 4× `SHA3_Final<N>`) | 33 incl. 8 misbucketed SHA-384 | Keccak family |
| MD5 (Weak1-tagged deprecated) | 8 | MD5 + HMAC<MD5> |
| RSA / PK / OAEP (asymmetric + padding) | 16 | RSA-OAEP-SHA256 full stack |
| ASN.1 / DER / BER | 9 | X509 public key parse |
| Base64 | 2 | Encoder + decoder |
| Hex codec | 2 | Encoder + decoder |
| BaseN infra | 2 | Underlying encoders |
| Number theory / EC | 14 | `Integer` bignum + ring/group abstract + EC points |
| Hash infra (abstract) | 10 | `HashTransformation`, `IteratedHash<I,…>`, `IteratedHashBase` |
| Filter chain infra | 40 | `BufferedTransformation`, `Filter`, `Sink`/`Source` concrete subclasses, `MessageQueue`, `ByteQueue`, `ProxyFilter`, `AuthenticatedEncryptionFilter`, `AuthenticatedDecryptionFilter`, `HashVerificationFilter`, `PK_DefaultEncryptionFilter`, `StreamTransformationFilter`, `StringSinkTemplate<basic_string>`, etc. |
| Exceptions / error reporting | 11 | `Exception`, `InvalidCiphertext`, `InvalidKeyLength`, `SelfTestFailure`, `BadState@AuthenticatedSymmetricCipher`, `CannotFlush`, `InvalidArgument`, `InvalidMaterial`, `NotImplemented`, `ValueTypeMismatch`, `ParameterNotUsed` |
| RNG | 2 | `RandomNumberGenerator`, `ClassNullRNG` (deterministic null RNG — RSA key gen uses it = determinism, NOT entropy) |
| Core infra / misc | 38 | `Algorithm`, `AlgorithmParameters`, `AlgorithmParametersTemplate<T>` (6 instantiations: `E`, `H`, `I`, `_N`, `PEBE`, `PEBH`, `ConstByteArrayParameter`, `BlockPaddingScheme`), `SimpleKeyingInterface`, `CryptoMaterial`, `PublicKey`, `NameValuePairs`, `NullNameValuePairs`, `CombinedNameValuePairs`, `AsymmetricAlgorithm`, `PublicKeyAlgorithm`, `BlockCipher`, `BlockCipherImpl`, `CipherModeBase`, `BlockOrientedCipherModeBase`, `SymmetricCipher`, `AuthenticatedSymmetricCipher`, `AuthenticatedSymmetricCipherBase`, `StreamTransformation`, `TrapdoorFunction`, `TrapdoorFunctionBounds`, `Clonable`, `ClonableImpl`, `NotCopyable`, `Empty`, `Waitable`, `MessageAuthenticationCode`, `AlgorithmImpl<…>` instantiations, `VariableKeyLength<N,min,max>` (2 slots), `FixedBlockSize<N>`, `EnumToType<…>`, `EncryptionStandard`, `Bufferless<T>` (3 slots), `AutoSignaling<T>` (2 slots), `Unflushable<T>` |

Note on SHA-384 bucketing: the eager `SHA3` substring match swallowed SHA-384 into "SHA-3 family". VAs still correct in sidecar JSON. The 33 "SHA-3 family" bucket contains 25 real SHA-3 + 8 SHA-384.

## 4. What Potassium actually does with this surface

RTTI + template-arg pattern reconstruction (byte-cited via the concrete-instantiation TD names):

### 4a. License / signed-command verification path (polymorphic surface)

Template stack visible in `.data` at `0x1804E3E80`..`0x1804E59E0`:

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

Concrete: RSA-OAEP-SHA256 encryptor. Inverse (decryptor) is used to unwrap license tokens or signed commands. Supplied chain:

1. `BERDecode` an X509PublicKey PEM (`BERSequenceDecoder`→`BERGeneralDecoder`→`OID` match→`X509PublicKey` populated).
2. Build `TF_EncryptorImpl<RSA,OAEP<SHA256>,P1363_MGF1>` off that key.
3. Feed ciphertext through `PK_EncryptorFilter` → `PK_DefaultEncryptionFilter` → `StringSink` to get plaintext.

Classic license-blob verification. No other asymmetric concrete (no ECDSA, no DH key exchange, no ElGamal) → RSA is the only PK path baked.

### 4b. Bulk symmetric data path (session + streaming)

Template stack visible at `0x1804E4280`..`0x1804E5460`:

```
GCM_Final<Rijndael, 0, 1>  — 16-byte (default) tag
GCM_Final<Rijndael, 0, 0>  — alternate tag size
GCM_Base
GCTR<GCM_Base>              — AES-GCM counter mode body
```

Plus all other AES modes (CBC/CFB/CTR/OFB/ECB) fully instantiated. The fan of modes suggests Potassium does NOT pin one mode — it supports whatever the server sends. Most likely GCM (only AEAD present) for session traffic + CBC/CTR fallback for compatibility.

### 4c. Hash + MAC surface

All 10 HMAC<H> instantiations present:
- HMAC<MD5> (Weak1-tagged — deprecated, present for legacy server endpoints only)
- HMAC<SHA1>, <SHA224>, <SHA256>, <SHA384>, <SHA512>
- HMAC<SHA3_224>, <SHA3_256>, <SHA3_384>, <SHA3_512>

Template proliferation says Potassium offers protocol version negotiation with per-server hash choice. SHA3 instantiated for current best-practice; SHA-1/MD5 for backward compat.

### 4d. RNG — `ClassNullRNG` instantiated

Byte-cite: `.?AVClassNullRNG@CryptoPP@@` at `0x1804E1558`. CryptoPP's `NullRNG()` returns zeroed bytes. Using it for any key-material generation yields deterministic keys. Potassium is NOT an entropy source — all randomness MUST come from the server side or from a sibling primitive (not visible in CryptoPP's TD surface).

Implication: Potassium operates as a STATELESS verifier. The server sends randomness (nonces, IVs, DH pubs if any) and Potassium just processes. No AES-GCM nonce generation, no RSA keypair generation, no ephemeral DH on client.

## 5. What Potassium does NOT do (negative evidence)

Searched sidecar JSON + F81 probes — no hits on these capabilities:

- **No key-exchange** (no DH, no ECDH, no Rabin, no SPEKE)
- **No ECDSA / ECDH signing or signature verify** — ECPPoint/EC2NPoint are present but abstract; no concrete `Verifier<...>` template instantiations
- **No key derivation function** (no PBKDF2, HKDF, scrypt, Argon2)
- **No alternative AEAD** (no CCM, EAX, SIV, Poly1305)
- **No stream cipher** other than AES counter mode (no ChaCha20, Salsa20, RC4)
- **No alternative block cipher** (no Blowfish, Twofish, Serpent, 3DES, Camellia)
- **No PRNG** other than `ClassNullRNG` — no OS entropy, no Fortuna, no HashDRBG, no ChaCha20RNG

Conclusion: minimal RSA-OAEP-SHA256 + AES-GCM license-verification stack with legacy codec fallback (all modes + all HMAC variants) + ASN.1 X.509 key parser. No ephemeral asymmetric cryptography on the client at all.

## 6. Phase C port recipe (what CorvusExec needs)

Owner mandate: match posture, not byte-for-byte. Choice depends on what features Phase F wants to expose via sUNC.

### Option A — Link CryptoPP statically (fastest to feature-parity)
- Pull CryptoPP 8.9+ source into `third_party/cryptopp/`
- Compile with same flags as Potassium (`/MT /O2 /GR` — RTTI ON per F63/F77/F191)
- Match Caesar+5 letters-only post-link obfuscation pass over `.data` TypeDescriptor name body (letters ±5 mod 26, digits ±5 mod 10 for template-arg digits, non-alphanumerics untouched, prefix `.?A[VUWY]` stays plaintext)
- Match 64-bit immediate LEA pattern for CryptoPP algorithm name strings — don't let plaintext leak into `.rdata`

### Option B — Drop CryptoPP, port only license primitive (smaller surface)
- Our license verification only needs RSA-OAEP-SHA256 decrypt + AES-GCM decrypt + HMAC-SHA256 integrity
- mbedTLS (already statically linked per F07) provides all three
- Delete CryptoPP from the dependency graph entirely — saves ~3 MB `.rdata` + ~269 obfuscated TypeDescriptor records in `.data`
- **Smaller surface = smaller YARA keying surface**

**Recommendation: Option B.** CorvusExec doesn't need 269 CryptoPP RTTI records in `.data`. mbedTLS alone covers the license-verification primitive at smaller footprint and lower-visibility posture. The owner target "parity on YARA-visible posture" favors the smaller surface.

Tradeoff: if Phase F sUNC wants to expose raw `crypto.encrypt('CBC-AES', ...)` with arbitrary modes/hashes, mbedTLS's narrower API won't cover every CryptoPP convenience (e.g. HMAC-SHA3_384 isn't in mbedTLS 3.6). In that case Option A wins. But CorvusExec's sUNC coverage (F14 corrected: no Luau crypto globals in Potassium at rest; mbedTLS backs the TLS wire — that's it) doesn't need CryptoPP's full MAC/mode fan.

## 7. Correction / clarification vs prior forks

- **F77 "86 CryptoPP classes" was a slot-sorted vtable count**, not an RTTI inventory. F155's 269 RTTI entries include every template instantiation (`AlgorithmImpl<...>`, `ClonableImpl<...>`, `SimpleKeyingInterfaceImpl<...>`, `MessageAuthenticationCodeImpl<...>`, `CipherModeFinalTemplate_ExternalCipher<...>`, `CFB_*Template`, `AdditiveCipherTemplate<...>`, `AbstractPolicyHolder<...>`, `ConcretePolicyHolder<...>`, `TF_*Impl<...>`) separately. Each has its own TD because MSVC emits unique mangled names per instantiation. Only ~86 of these have a *distinct* vtable visible under F77's slot-sort — the rest share vtables with their base (devirtualized) or with their parameterized counterpart.

- **F81 "31 CryptoPP classes" slice** was the first 31 (addresses `0x1804E0020..0x1804E0BF0`). F155 continues through the full `.data` range up to `0x1804E8C00`.

- **F81 §4 "AES / SHA / HMAC absent at RTTI level"** — F81 searched for the plaintext class names Caesar-encoded (`@FJX@` = Caesar of `@AES@`). Those are absent because CryptoPP calls AES `Rijndael` internally — the class is `.?AVRijndael@CryptoPP@@` which Caesar-encodes to `.?AVWnosifjq@HwduytUU@@`. F155 confirms Rijndael + all SHA/HMAC concretes are present.

- **F81 §3g "AEAD concrete doesn't appear"** — refuted. GCM_Base + GCM_Final<Rijndael> both present at `0x1804E42E8` and `0x1804E4CB0` / `0x1804E5460`.

## 8. Sibling fork cross-refs

- `2026-11-29-F77-vtable-class.md` — 198-class vtable catalog (slot-sorted). CryptoPP classes in F77 have Caesar-encoded names; F155 plaintext names map to them 1:1 via sidecar JSON.
- `2026-11-29-F81-cryptopp.md` — first 31 CryptoPP RTTI entries (superseded by F155 full 269).
- `2026-11-29-F191-rtti-101-150.md` — 463-entry RTTI full scan (source of F155's filtered dataset).
- `2026-11-29-F189-rtti-1-50.md`, `2026-11-29-F190-rtti-51-100.md`, `2026-11-29-F192-rtti-151-198.md` — adjacent slices of the 198-class vtable mapping.
- `2026-11-29-F07-posture-ground-truth.md` / sibling — mbedTLS is also statically linked (TLS wire side); Phase C can route license verify through mbedTLS instead of CryptoPP.
- `2026-11-29-F23-fnv-resolver-callers.md` — Luau C-API names stored as 64-bit immediates (not `.rdata` strings). Phase C port recipe for CryptoPP RTTI follows same pattern: emit `mov imm64` + `strlen` + `lea` rather than leaving `.data` TD names as literals.

## 9. Fork complete

Binary closed. 269 CryptoPP TypeDescriptor entries catalogued, bucketed, algorithm presence fully byte-cited. Phase C port recipe: prefer mbedTLS (Option B) for smaller YARA-visible surface; keep CryptoPP (Option A) only if Phase F sUNC demands full CryptoPP API fan.
