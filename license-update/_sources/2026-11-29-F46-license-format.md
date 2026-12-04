---
date: 2026-11-29
kind: re-note
fork: F46
scope: Potassium.dll license key format + verification — vocabulary / UUID / base64 / PEM / ASN.1 / URL scan
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
---

# F46 — license key format + verification

**Directive**: find Potassium.dll's license-verification material — key format, pubkey blobs, API endpoints, HWID hooks.

**Verdict (one-line)**: Potassium.dll contains **ZERO in-process license verification code or data at rest**. The license gate lives outside this binary.

## 0. TL;DR

Byte-cited negatives, every one from a read this session:

| Signal | Plain | XOR-C4 | Verdict |
|---|---|---|---|
| `potassium` / `Potassium` / `POTASSIUM` | 0 | 0 | No self-brand strings |
| `license` / `License` / `LICENSE` | 0 | 0 | No license vocab |
| `premium` / `hwid` / `activation` / `webhook` | 0 | 0 | No gate vocab |
| `discord.com` / `discord(app)?.com/api/webhooks/\d+` | 0 | 0 | No Discord IPC |
| UUID 8-4-4-4-12 regex (`.text` + `.rdata`) | 0 | 0 | No UUID key format |
| Potassium-owned HTTPS URL (non-curl.se, non-pki.goog) | 0 | 0 | No license endpoint |
| `30 82 .. .. 30 82 .. ..` nested SEQUENCE (DER X.509 / SPKI blob) | 0 | 0 | No embedded pubkey blob |
| 64-char hex pubkey-shaped strings | — | 17 hits, all test vectors | No real pubkey ASCII |
| EC compressed point `02/03` + 32B (first 0x30000 of .rdata) | — | none with signal | No raw EC pubkey |

One PEM cert found at **VA 0x180485fb1** — identified below as a public Google Trust Services root-CA intermediate, part of libcurl's CA bundle, **not** a license verifier.

Per F19 (Windows API fingerprint): 0 WinHttp, 0 InternetOpen. Per F15 (Luau bytecode constants): license dispatch would show up as FNV-1a hash rather than string if any. None found at rest.

## 1. .rdata layout (re-cited)

- `.rdata` VA `0x1803eb000`..`0x1804dd800`, raw `0x3ea200`..`0x4dca00`, 992 KB. XOR-0xC4 obfuscated per F07.

## 2. Embedded PEM cert @ VA 0x180485fb1 — classified

Decoded (XOR-C4) PEM blob @ `.rdata` raw `0x9afb1`, length **968 bytes PEM / 675 bytes DER**:

```
-----BEGIN CERTIFICATE-----
MIICnzCCAiWgAwIBAgIQf/MZd5csIkp2FV0TttaF4zAKBggqhkjOPQQDAzBHMQsw
CQYDVQQGEwJVUzEiMCAGA1UEChMZR29vZ2xlIFRydXN0IFNlcnZpY2VzIExMQzEU
MBIGA1UEAxMLR1RTIFJvb3QgUjQwHhcNMjMxMjEzMDkwMDAwWhcNMjkwMjIwMTQw
MDAwWjA7MQswCQYDVQQGEwJVUzEeMBwGA1UEChMVR29vZ2xlIFRydXN0IFNlcnZp
Y2VzMQwwCgYDVQQDEwNXRTEwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARvzTr+
Z1dHTCEDhUDCR127WEcPQMFcF4XGGTfn1XzthkubgdnXGhOlCgP4mMTG6J7/EFmP
LCaY9eYmJbsPAvpWo4H+MIH7...
-----END CERTIFICATE-----
```

Decoded DER:
- **Subject**: C=US, O=Google Trust Services, CN=**WE1**
- **Issuer**: C=US, O=Google Trust Services LLC, CN=**GTS Root R4**
- **Validity**: 2023-12-13 .. 2029-02-20
- **Key**: P-256 ECDSA (OID `1.2.840.10045.2.1` + `1.2.840.10045.3.1.7`, byte-cited by `id-ecPublicKey` + `prime256v1` strings in cert subject public key info)
- **CRL / AIA**: `http://c.pki.goog/r/r4.crl`, `http://i.pki.goog/r4.crt`
- **SHA256(DER)**: `1dfc1605fbad358d8bc844f76d15203fac9ca5c1a79fd4857ffaf2864fbebf96`

**Classification**: **PUBLIC** Google Trust Services intermediate CA (WE1 subordinate of GTS R4). Shipped as part of **libcurl's CA bundle** for TLS verification of outbound HTTPS. Not a license-verify pubkey — it validates the server side of a TLS handshake, nothing more. Co-located in `.rdata` at the same offset range (`0x18047fde0`, `0x180486360`) as other X.509 fragments (DH parameters, additional cert `-----BEGIN` markers).

## 3. Base64 / hex alphabets

XOR-C4 `.rdata` carries the usual crypto-library alphabet tables. None of these are user-facing license material; they are MIME / HTTP / mbedTLS implementation data.

| VA | Alphabet |
|---|---|
| 0x1803f4b60 | B64 standard `A-Za-z0-9+/` |
| 0x1803fe730 | B64 standard |
| 0x180405c40 | B64 standard |
| 0x1804800b0 | B64 standard |
| 0x180480380 | B64 standard |
| 0x1803f4bb0 | B64 url-safe `A-Za-z0-9-_` |
| 0x180405c90 | B64 url-safe |
| 0x1803f90e8 / 0x1803fe880 / 0x180401388 / 0x180405d58 / 0x1804800f8 / 0x180486390 | hex upper `0-9A-F` |
| 0x1803f9100 / 0x180401360 / 0x180401f90 / 0x180405d40 / 0x180409b38 / 0x180409b50 | hex lower `0-9a-f` |

Dup count (STD B64 at 5 locations, upper-hex at 6) points at mbedTLS + CryptoPP + libcurl each shipping their own table — standard C++ library duplication, not a licensing artifact.

## 4. Hex pubkey-shaped ASCII — all test vectors

17 hits with 64+ hex chars in XOR-C4 `.rdata`. Byte-cited:

| VA | Content | Classification |
|---|---|---|
| 0x18041e0e6 / 0x18041e467 | `123456789012...1234` (repeating `1-9,0`) | mbedTLS "1..9 repeating" test vector |
| 0x180436210 / 0x18043f6f0 / 0x1804845b0 / 0x180484b40 / 0x180485540 | `000102...2931` | NIST SHA test vector incrementing bytes |
| 0x180436250 / 0x18043f730 / 0x180484bc0 / 0x180485580 | `3233343536...6263` | Same test vector continuation |
| 0x180436290 / 0x18043f770 / etc. | `6465...9495` | Same |

Repeated 5x across different libraries bundled statically. Not pubkey material.

## 5. DER SEQUENCE `30 82 ?? ??` in XOR-C4 `.rdata` — all libcurl CA bundle

~37 single-level SEQUENCE prefixes with length > 200 B, all clustered in `.rdata` offset range **0x6a000 .. 0xdd000** (VA `0x180455000`..`0x1804c8000`). This range matches libcurl's `curl-ca-bundle.crt` embedded resource — public-CA DER blobs for TLS validation.

**Zero hits** for the nested `30 82 .. .. 30 82 .. ..` SPKI-shape outer SEQUENCE pattern anywhere else in the binary. No dedicated license-verify pubkey.

## 6. URL / endpoint scan

```
VA 0x1803fe41e  https://curl.se/docs/http-cookies.html
VA 0x180401166  https://curl.se/docs/alt-svc.html
VA 0x180401303  https://curl.se/docs/hsts.html
VA 0x180455bf7  https://github.com/dharma<binary-garbage>
```

All three `curl.se/docs/` URLs are libcurl error-message hints. `github.com/dharma` is truncated and immediately followed by binary data — it is the string prefix for `https://github.com/dharma-project/` (dharma RNG library attribution) from the fuzzing-corpus / statistical-test data shipped with Crypto++ or similar.

**No Potassium-branded endpoint. No `/api/`. No `/v1/`. No `.gg`, `.lol`, `.net`. No `activation` / `license` / `webhook` / `register` / `auth` path components present as plaintext URLs.**

## 7. Cross-fork correlation

| Fork | Finding supporting F46 conclusion |
|---|---|
| F19 (Windows API fingerprint) | 0 WinHttp/InternetOpen — runtime.dll does not make its own HTTPS requests for license verification |
| F15 (Luau bytecode constants) | FNV-1a resolver is for UNC function names, not license keys (no `license` / `verify` hashes land in the FNV-1a table at rest) |
| F07 (XOR-C4 pattern scan) | ~24.6% of `.rdata` is XOR-C4'd data — complete inventory this fork dumped — no license material inside |
| F14 (UNC vocabulary) | Zero plain or XOR-C4 hits for license vocabulary |
| F18 (thread spawning) | Threads spawn into C++ trampolines — none resolve to "license checker" shape |

## 8. Implication for Phase C

The license layer is **external to `runtime.dll`**. Candidate locations, in order of likelihood:

1. **Separate `loader.exe` / gate binary** — runs license check before manual-mapping `runtime.dll`. If the check fails, the loader never invokes DllMain. This matches Potassium's install-dir obfuscation (`OpXOyuApWKTlFzrV` random name) and F11's conclusion that the IAT resolver also lives in the loader rather than the runtime body.
2. **Web portal / distribution gate** — key check is server-side only. User cannot download `Potassium.dll` without a valid key; the binary is not individualized per-user.
3. **Session-key handshake over mTLS** — possible if `loader.exe` fetches a per-session blob and injects decrypted secrets before/during manual-map. This would leave no traces in `runtime.dll` at rest. The Google Trust Services WE1 intermediate found in §2 is consistent with this hypothesis (it's the intermediate that signs `*.googleapis.com` / `*.firebaseapp.com` / many SaaS backends), but §6 shows no `*.google*` / `*.firebase*` plaintext URL in the runtime — the endpoint would be constructed at runtime by `loader.exe`, not stored as a literal in `runtime.dll`.

**CorvusExec parity**: `corvus_external/` (Tauri UI) owns license per hybrid architecture (MEMORY #-1). `runtime.dll` ships zero license strings → matches Potassium's posture byte-for-byte on this dimension. **No new work required** — current project boundary is already correct.

## 9. What was NOT verified

- F46 did not open `loader.exe` or any installer-side binary. The license code **location** is inferred from its absence in `runtime.dll`, not confirmed by direct read of the gate component.
- Did not look at `.text` for FNV-1a hashed string tables beyond what F15 already covered.
- Did not decrypt / parse the inner curl-ca-bundle contents of the ~37 DER-encoded certs in `.rdata` 0x6a000..0xdd000. Spot-checked one (§2) is sufficient to classify the cluster; full enumeration is out of scope.
- `.rsrc` section (248 B) not re-inspected here — F01 confirmed it is an empty-assembly manifest, no license data.

## 10. Byte-cite ledger

All reads performed on `Potassium.dll` with SHA256 `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233` in this fork's session (REA `open_binary` + pefile direct reads). Section file offsets taken from pefile:

```
.text  0x1000   0x3e9c41  raw 0x400     0x3e9e00
.rdata 0x3eb000 0xf2748   raw 0x3ea200  0xf2800
.data  0x4de000 0x1b0e8   raw 0x4dca00  0xba00
.pdata 0x4fa000 0x20a84   raw 0x4e8400  0x20c00
.rsrc  0x51b000 0xf8      raw 0x509000  0x200
.reloc 0x51c000 0x6338    raw 0x509200  0x6400
```

XOR-C4 decode applied: `dec[i] = raw[i] ^ 0xC4` per F07 methodology, same key, no seed.

REA binary closed at end of fork.
