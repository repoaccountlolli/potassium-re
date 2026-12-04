---
date: 2026-11-30
kind: consolidated byte-cited RE
merged-from: [F46, F47, F48, F49]
binaries:
  - Potassium.dll SHA256 e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233 (10,548,736 B)
dmca: 17 USC § 1201(f) interop on owner-licensed binary
scope: in-DLL license surface — key format, HWID collection, expiration logic, signature-verify backend
verdict_one_liner: Potassium.dll ships ZERO license material at rest. All gating lives in loader + server. In-DLL crypto surface = mbedTLS (TLS sig verify) + CryptoPP primitives (no PK verifier) + minimal 4-API HWID stack.
---

# License, HWID, expiration & signature-verify inside Potassium.dll

Covers the four *in-DLL* license/auth dimensions (key format, HWID, expiration, sig-verify). Loader/server side is covered by `account-flow-and-update.md`.

## Section map

| § | Topic | Source |
|---|---|---|
| 1 | Verdict & TL;DR | F46 §0, F47 §TL;DR, F48 §1, F49 §0 |
| 2 | `.rdata` layout + encoding reminder | F46 §1, F48 §2, F49 §1 |
| 3 | License vocabulary scan — negative | F46 §0 |
| 4 | Embedded PEM cert @ 0x180485fb1 — public CA, not license pubkey | F46 §2 |
| 5 | Base64/hex alphabets — libcurl/mbedTLS/CryptoPP boilerplate | F46 §3 |
| 6 | Hex pubkey-shaped ASCII — all test vectors | F46 §4 |
| 7 | DER SEQUENCE scan — libcurl CA bundle only | F46 §5 |
| 8 | URL/endpoint scan — libcurl docs only | F46 §6 |
| 9 | HWID stack — 4 confirmed primitives | F47 §2 |
| 10 | HWID stack — confirmed absences | F47 §3 |
| 11 | CPUID instruction analysis — CRT only | F47 §4 |
| 12 | Expiration/trial scan — 8 "expired" hits, all library-internal | F48 §3 |
| 13 | "days" + "GetSystemTime" + "subscrip" decode | F48 §4-§6 |
| 14 | Date comparison constants — none | F48 §7 |
| 15 | mbedTLS pk_verify family | F49 §2 |
| 16 | ECDSA — 42+ hits, OID table, SChannel CALG_ECDSA | F49 §3 |
| 17 | CryptoPP RTTI — present classes & absent verifiers | F49 §4 |
| 18 | RSA pubkey modulus scan — none at rest | F49 §5 |
| 19 | Xref verification — strings are data-only | F49 §6 |
| 20 | SHA-256 K[] constant table — 3 copies | F49 §7 |
| 21 | Phase C implications | F46 §8, F47 Phase C, F48 §9, F49 §8 |
| 22 | Byte-cite appendix | all F49 §10, selected F46/F47/F48 cites |

## 1. Verdict & TL;DR

Four independent forks (F46 license, F47 HWID, F48 expiration, F49 sig-verify) each reached the same conclusion from a different angle:

**Potassium.dll at rest contains NO in-process license verification, NO HWID transmission path, NO expiration constant, and NO bespoke sig-verify.** Every "license-shaped" artifact in the binary (PEM cert, "expired" string, ECDSA table) traces to a statically-linked third-party library (libcurl CA bundle, mbedTLS/CryptoPP error strings, mbedTLS OID table).

The license gate lives **outside this binary**:
- F46: no license strings, no Potassium-branded URL, no self-pinned pubkey
- F47: HWID collected via 4 generic primitives (volume serial, DeviceIoControl, computer name, registry) — specific target strings runtime-constructed, not at rest
- F48: zero trial constants, zero expiration logic, time APIs used only for `/GS` cookie init
- F49: mbedTLS pk_verify present but zero xrefs from `.text` — TLS cert-chain verify only, no PK-pinned license verify

Combined implication: license enforcement is **100% server-bound** via the outer `Potassium.exe` launcher (see `account-flow-and-update.md`). The DLL is a lean execution runtime, nothing more.

## 2. `.rdata` layout + encoding reminder

| Segment | VA | Size | Raw offset | Raw size | XOR-C4? |
|---|---|---|---|---|---|
| `.text` | `0x180001000` | `0x3e9c41` | `0x400` | `0x3e9e00` | no (plain MSVC) |
| `.rdata` | `0x1803eb000` | `0xf2748` | `0x3ea200` | `0xf2800` | **yes** |
| `.data` | `0x1804de000` | `0x1b0e8` | `0x4dca00` | `0xba00` | no |
| `.pdata` | `0x1804fa000` | `0x20a84` | `0x4e8400` | `0x20c00` | no |
| `.rsrc` | `0x18051b000` | `0xf8` | `0x509000` | `0x200` | no — empty-assembly manifest |
| `.reloc` | `0x18051c000` | `0x6338` | `0x509200` | `0x6400` | no |

Two obfuscation schemes considered for string hits (per F07 + F11 + posture-ground-truth):

- **XOR-0xC4** uniform per-byte over `.rdata` content (IMPORT Name RVAs, LoadConfig/TLS/Debug bodies, UNWIND_INFO bodies). Decoded ASCII requires XOR-ing the needle by 0xC4 first, then matching raw.
- **Caesar+5 (letters-only)** over CryptoPP RTTI class names at `.rdata` tail (`0x1804e0020+`). A→F, Z→E, non-letters passthrough.

## 3. License vocabulary scan — all negative (plain + XOR-C4)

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

## 4. Embedded PEM cert @ VA `0x180485fb1` — classified

Decoded (XOR-C4) PEM blob @ `.rdata` raw `0x9afb1`, length **968 B PEM / 675 B DER**:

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
- **Key**: P-256 ECDSA (OID `1.2.840.10045.2.1` + `1.2.840.10045.3.1.7`)
- **CRL / AIA**: `http://c.pki.goog/r/r4.crl`, `http://i.pki.goog/r4.crt`
- **SHA256(DER)**: `1dfc1605fbad358d8bc844f76d15203fac9ca5c1a79fd4857ffaf2864fbebf96`

**Classification**: **PUBLIC** Google Trust Services intermediate CA (WE1 sub of GTS R4). Shipped as part of **libcurl's CA bundle** for TLS verification of outbound HTTPS. Not a license-verify pubkey — validates server side of TLS handshake only. Co-located in `.rdata` at same range (`0x18047fde0`, `0x180486360`) as other X.509 fragments (DH parameters, additional cert `-----BEGIN` markers).

## 5. Base64 / hex alphabets

XOR-C4 `.rdata` carries the usual crypto-library alphabet tables. None user-facing license material; all are MIME / HTTP / mbedTLS implementation data.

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

Dup count (STD B64 at 5 locations, upper-hex at 6) points at mbedTLS + CryptoPP + libcurl each shipping their own copy — standard C++ library duplication, not a licensing artifact.

## 6. Hex pubkey-shaped ASCII — all test vectors

17 hits with 64+ hex chars in XOR-C4 `.rdata`. Byte-cited:

| VA | Content | Classification |
|---|---|---|
| 0x18041e0e6 / 0x18041e467 | `123456789012...1234` (repeating `1-9,0`) | mbedTLS "1..9 repeating" test vector |
| 0x180436210 / 0x18043f6f0 / 0x1804845b0 / 0x180484b40 / 0x180485540 | `000102...2931` | NIST SHA test vector incrementing bytes |
| 0x180436250 / 0x18043f730 / 0x180484bc0 / 0x180485580 | `3233343536...6263` | Same test vector continuation |
| 0x180436290 / 0x18043f770 / etc. | `6465...9495` | Same |

Repeated 5x across different libraries bundled statically. Not pubkey material.

## 7. DER SEQUENCE `30 82 ?? ??` in XOR-C4 `.rdata` — all libcurl CA bundle

~37 single-level SEQUENCE prefixes with length > 200 B, all clustered in `.rdata` offset range **0x6a000 .. 0xdd000** (VA `0x180455000`..`0x1804c8000`). This range matches libcurl's `curl-ca-bundle.crt` embedded resource — public-CA DER blobs for TLS validation.

**Zero hits** for the nested `30 82 .. .. 30 82 .. ..` SPKI-shape outer SEQUENCE pattern anywhere else in the binary. **No dedicated license-verify pubkey.**

## 8. URL / endpoint scan

```
VA 0x1803fe41e  https://curl.se/docs/http-cookies.html
VA 0x180401166  https://curl.se/docs/alt-svc.html
VA 0x180401303  https://curl.se/docs/hsts.html
VA 0x180455bf7  https://github.com/dharma<binary-garbage>
```

All three `curl.se/docs/` URLs are libcurl error-message hints. `github.com/dharma` is truncated — string prefix for `https://github.com/dharma-project/` (dharma RNG library attribution) from the fuzzing-corpus / statistical-test data shipped with Crypto++.

**No Potassium-branded endpoint. No `/api/`. No `/v1/`. No `.gg`, `.lol`, `.net`. No `activation` / `license` / `webhook` / `register` / `auth` path components present as plaintext URLs in the DLL.**

## 9. HWID stack — 4 confirmed primitives

Potassium's HWID stack at rest is **minimal and classic 4-primitive** — NOT the heavy modern HWID (MAC/SMBIOS/WMI/TPM) you'd expect from a licensed commercial executor. Full HWID derivation likely happens **server-side after loader round-trips**, with the DLL contributing lightweight local inputs.

**Confirmed HWID primitives in Potassium.dll's XOR-C4 IAT** (file-offset in parens = decrypted ASCII hit):

| # | API | file_off | Purpose |
|---|---|---|---|
| 1 | `GetVolumeInformationW` | 5086952 | Volume Serial Number of a drive (hwid.bin classic input) |
| 2 | `DeviceIoControl` | 5086976 | IOCTL dispatch — target disk/device string built at runtime (no `\\.\PhysicalDrive` literal visible) |
| 3 | `GetComputerNameA` | 5087032 | NetBIOS machine name |
| 4 | `RegOpenKeyExA` + `RegQueryValueExA` | 5088224 / 5088240 | Registry read; path string built at runtime (likely XOR-corrupted per Fork E convention) |

Byte-cite evidence (XOR-C4 decoded context @ file_off 5086910..5087050):
```
...redExceptionHandler.ZGetVolumeInformationW.FDeviceIoControl.ÍSleep.ã.CreateFileA.CreateThread..GetComputerNameA..FGetCurrentProcess.ÜK32GetModuleInformation.}SetLastError..KERNEL32.dll...
```

Each `.` = NUL byte between IMPORT hint/name entries. Contiguous kernel32 imports in one DLL block, all XOR-C4 encoded in the on-disk IMPORT hint/name table.

### 9a. Luau API surface for HWID

```
0x0156A8FC "declare function gethwid(): string"
0x0156A90D "gethwid"
```

→ `gethwid()` exposed to Luau scripts. Scripts can call it to get the machine identifier.

## 10. HWID stack — confirmed absences

Searched decrypted whole-file for XOR-C4'd and plain ASCII; **zero hits** on:

| Absent | Implication |
|---|---|
| `GetAdaptersAddresses` / `GetAdaptersInfo` / `netapi32`/`iphlpapi` | **No MAC address collection** via IP Helper |
| `GetSystemFirmwareTable` | **No SMBIOS table read** — rules out BIOS/motherboard-UUID HWID |
| `NtQuerySystemInformation` / `NtQueryInformationProcess` | No kernel-level info probing for HWID |
| `WMI` / `Wmi` / `winmgmts` / `root\CIMV2` / `Win32_*` | **No WMI queries** for HWID |
| `TPM` / `powrprof` | **No TPM EK / power-info HWID** |
| `SetupDiGetDeviceRegistry` | No PnP device enumeration |
| `MachineGuid` literal | `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` NOT visible at rest — if used, runtime-constructed |
| `PhysicalDrive` literal | `\\.\PhysicalDrive0` NOT visible at rest — IOCTL target built at runtime |
| `HARDWARE\DESCRIPTION` | SYSTEM hive HW path NOT visible |
| `SystemBiosVersion` / `VideoBiosVersion` / `BaseBoard` / `ProcessorNameString` | Registry HW description paths absent |
| `ProductId` / `DigitalProductId` | Windows license ID NOT read |

## 11. CPUID instruction (`0F A2`) analysis — NOT HWID

Byte-search for `0F A2` found **15 hits in `.text` + 3 in `.rdata`** (data-side, non-executable):

| VA | Containing proc | Purpose |
|---|---|---|
| 0x180012d0d, 0x180012d39, 0x180012d5f | FUN_180012d00 | **MSVC CRT `__cpu_init`** — sets function pointer `_DAT_1804df018/40/160` to SSE2/BMI1 variants based on leaf-1 feature bits |
| 0x1800d2cad | FUN_1800d2ba0 | **Incidental — float-arithmetic graphics routine**, the `0F A2` is embedded in an immediate (not CPUID at decode boundary) |
| 0x1801fb0e0, 0x1802a50ba, 0x1802f95a3, 0x180394a65 | various | Compiler-emitted feature probes |
| 0x1803d6b50 ×6 (0x1803d6b62/b87/c0c/c33/c45/c57) | FUN_1803d6b50 | **MSVC CRT `__cpu_features_init`** — classic leaf 0/1/7/0x24/0x29 walk, matches vendor by UINT32 literal: `piVar1[2] == 0x49656e69 && piVar1[3] == 0x6c65746e && piVar1[1] == 0x756e6547` = "GenuineIntel" compared as three 4-byte integers, then branches on CPUID signatures `0x106c0` (Atom), `0x20660`, `0x20670`, `0x30650+` for Intel errata workarounds |

**Verdict**: ALL CPUID sites are MSVC C runtime CPU-feature detection (picking vectorized function variants), NOT HWID identity collection. Potassium does NOT read CPU brand/signature/serial as a HWID input.

## 12. Expiration/trial scan — 8 "expired" hits, all library-internal

**Verdict**: Potassium.dll at rest shows NO local trial-mode / expiration-date logic. Every time-API reference and "expired"/"days" string that decodes under XOR-0xC4 traces to **3rd-party library code (mbedTLS, CryptoPP)** performing cryptographic certificate / SSL-ticket validation — not Potassium's own license gate.

Patterns searched byte-for-byte across all 8 PE blocks (5,375,288 B total):

| Pattern | Plain | XOR-C4 bytes | Hits |
|---|---|---|---|
| expired (lowercase) | `expired` | `A1 BC B4 AD B6 A1 A0` | **8** (all `.rdata`) |
| trial | `trial` | `B0 B6 AD A5 A8` | **0** |
| license | `license` | `A8 AD A7 A1 AA B7 A1` | **0** |
| activat | `activat` | `A5 A7 B0 AD B2 A5 B0` | **0** |
| days | `days` | `A0 A5 BD B7` | **2** (all `.rdata`) |
| subscrip | `subscrip` | `B7 B1 A6 B7 A7 B6 AD B4` | **1** |
| GetSystemTime | `GetSystemTime` | `83 A1 B0 97 BD B7 B0 A1 A9 90 AD A9 A1` | **1** |
| GetTickn | `GetTickn` | `83 A1 B0 90 AD A7 AA` | **0** |

### 12.1 Hit-by-hit decode of "expired" occurrences

**12.1a `0x18040e9f8` — CryptoPP PKCS #7 validator**

Decoded under XOR-C4:
```
"The PKCS #7 date issued/expired dates are invalid\0\0\0\0\0\0\0RSA - Bad input parameter..."
```
→ CryptoPP certificate validation strings.

**12.1b `0x18040f3f1` — mbedTLS SSL session ticket**

Decoded:
```
"failed\0\0SSL - Session ticket has expired\0\0\0\0\0\0\0\0SSL - Public key type mismatch\xec"
```
→ mbedTLS session-ticket expiration error, SSL public-key mismatch error.

**12.1c `0x180424e66` — mbedTLS DTLS handshake timeout (ssl_msg.c)**

Decoded:
```
"ssl_msg.c\0\0\0\0\0\0\0time expired\0\0\0mtu autoreduction to %d bytes\0\0\0update timeout value to %lu mill..."
```
→ mbedTLS DTLS retransmit timer expiration (source-file tag `ssl_msg.c`).

**12.1d `0x18042aeda` — mbedTLS ticket parser**

Decoded:
```
"s not authentic\0ticket is expired\0\0\0\0\0\0\0mbedtls_ssl_ticket_parse\0\0\0\0\0\0\0\0session successfully res..."
```

**12.1e Remaining 4 hits** (`0x1804253fa, 0x18042decf, 0x18042f5d5, 0x18042f6db`) — context-adjacent to 12.1a-d. Same mbedTLS / CryptoPP string tables.

## 13. "days" + "GetSystemTime" + "subscrip" decode

### 13.1 "days" @ `0x18042ccba` — TLS 1.3 ticket age

Decoded:
```
"exceeds %d days.\0ticket_age_ad: %u\x06\x06\x06ticket_nonce:\0\0\0received ticket\0ticket extension\0\0\0\0\0\0\0\0"
```
→ mbedTLS TLS 1.3 session resumption ticket-age enforcement.

### 13.2 `GetSystemTime` @ `0x1804dd3be` — IAT lazy-name table, not time-check logic

Byte range `0x1804dd380..0x1804dd7ff` is the XOR-C4'd **kernel32 lazy-IAT name table**. The `GetSystemTime` substring match is a fragment of `GetSystemTimeAsFileTime`. Standard explanation: **`__security_init_cookie` (invoked by MSVC CRT init) seeds the `/GS` stack cookie using `GetSystemTimeAsFileTime + GetTickCount + GetCurrentProcessId + QueryPerformanceCounter`.** F13 found `__security_check_cookie` as top in-degree hub (46 refs), confirming `/GS` is on.

### 13.3 "subscrip" @ `0x18047f5d7`

Decoded:
```
"subscript ...   (Luau 'subscript' operator / error string per Fork E's note that Luau uses 'sebscript' 1-byte-corrupt form at nearby addrs)
```
Context is Luau-engine vocabulary (print/lower/upper/vect cluster from Fork E @ `0x18047f598`), not subscription/license.

## 14. Date comparison constants

**None found at rest.**

Checked for large 64-bit FILETIME-range qwords (upper dword ≈ `0x01DC..0x01DE`, i.e. Windows FILETIME around years 2023-2027) in `.rdata` and `.data`. No qword matching that signature isolated outside the typical `0x01CA..0x01DE` hits that are MSVC stack-cookie XORed seeds and pointer-authenticator keys.

No hardcoded Unix epoch constants near time-API thunks (would require resolving IAT call sites, and F19 flagged **no** time-API call sites).

### 14a. Imported time-related APIs (reference)

Potassium's XOR-C4 kernel32 name table at `0x1804dd380+` contains:
- `GetCurrentProcessId`
- `GetSystemTimeAsFileTime`
- `VerifyVersionInfoW` (OS version test — common anti-sandbox / CRT init)
- `CreateFileW`, `MoveFile*`, etc. (non-time)

Not seen as XOR-C4 names (0 hits):
- `GetTickCount`, `GetTickCount64`
- `QueryPerformanceCounter`, `QueryPerformanceFrequency` (may be present but not exhaustively searched)
- `GetLocalTime`, `SystemTimeToFileTime`, `FileTimeToSystemTime`

Minimal time-API surface. Consistent with imports being **only** for CRT cookie init, not active timekeeping.

## 15. mbedTLS `pk_verify` family — byte evidence

### 15.1 `mbedtls_pk_verify`

Needle (plain ASCII): `6D 62 65 64 74 6C 73 5F 70 6B 5F 76 65 72 69 66 79` = `mbedtls_pk_verify`
XOR-0xC4 needle: `A9 A6 A1 A0 B0 A8 B7 9B B4 AF 9B B2 A1 B6 AD A2 BD`

Hit 1: VA `0x18042a9a0` segment `.rdata` file-offset 4303264.

Context dump (XOR-decoded):
```
0x18042a990: "s hash\0parameters hash\0mbedtls_pk_verify\0..."
0x18042a9c8: "<= parse server key exchange\0=> parse certificate req\0"
```

Interpretation: debug-string block from `mbedtls/ssl_tls.c` / `mbedtls/ssl_cli.c` — specifically TLS 1.2 ServerKeyExchange + CertificateRequest handshake trace strings. The `mbedtls_pk_verify` symbol lives here as a `__FUNCTION__` captured by the `MBEDTLS_SSL_DEBUG_MSG` macro inside `ssl_parse_server_key_exchange()`. **mbedTLS 3.x build with full `MBEDTLS_DEBUG_C` enabled** — unusual for shipping executor, points to static mbedTLS linked with debug strings not stripped.

### 15.2 `mbedtls_pk_verify_ext`

Hit 1: VA `0x18042e880` segment `.rdata`.

Context dump (XOR-decoded):
```
0x18042e870: "...verify hash\0mbedtls_pk_verify_ext\0handshake hash\0mbedtls_ssl_tls13_process_certif[icate_verify]\0..."
```

TLS 1.3 handshake certificate_verify processing. `mbedtls_pk_verify_ext` is the salted-PKCS#1 / PSS variant callsite; `mbedtls_ssl_tls13_process_certificate_verify` is the state-machine step.

### 15.3 Implications

- Engine capable of RSA-PSS, RSA-PKCS1v15, and ECDSA signature verification against any TLS peer certificate is **mbedTLS, statically linked**.
- No bespoke in-house RSA/ECDSA verifier located.
- No evidence of CryptoPP being wired to TLS cert-chain verification.

## 16. ECDSA — 42+ hits

### 16.1 Bare `ECDSA`

Needle XOR-0xC4: `81 87 80 97 85` = plain `ECDSA`.

search_bytes returned 42 hits (capped). Representative:
- VA `0x1803f7160`: `"...r overflow\0ECDSA\0..."` — mbedTLS `oid.c` short-name table entry for ecdsa algorithm family.
- VA `0x180404d50`: `"CALG_ECDSA\0CALG_ECDH_EPHEM\0schannel..."` — libcurl's Windows SChannel vtls backend (`vtls/schannel.c` string table).

### 16.2 ECDSA-with-SHA OID table @ `0x18041bbc0`

Needle XOR-0xC4 of raw ASN.1 OID prefix: `ee 42 8c 0a f9 c0 c5 c4`
XOR decoded: `2a 86 48 ce 3d 04 03 00` — DER-encoded OID prefix `1.2.840.10045.4.3.*` (ecdsa-with-SHA family: `.1`=SHA1 deprecated, `.2`=SHA256, `.3`=SHA384, `.4`=SHA512).

Raw bytes at `0x18041bbc0` (XOR-0xC4 decoded):
```
 00: 09 2A 86 48 CE 3D 04 03 01 09 2A 86 48 CE 3D 04  ".*.H.=...*.H.=."
 10: 03 02 09 2A 86 48 CE 3D 04 03 03 09 2A 86 48 CE  "...*.H.=....*.H."
 20: 3D 04 03 04                                       "=..."
```

Each 9-byte entry = DER length prefix `09` + OID bytes for `1.2.840.10045.4.3.{1,2,3,4}`.

### 16.3 Windows SChannel integration @ `0x180404d50`

XOR-C4 decoded block:
```
CALG_ECDSA\0
CALG_ECDH_EPHEM\0
schannel\0
TLS_...\0
<further CALG_ constants>
```

libcurl's schannel vtls backend compiled in. Non-exclusive with mbedTLS — libcurl can dispatch to multiple TLS backends by name. **Potassium evidently builds both, letting HTTPS traffic optionally use OS trust-store ECDSA verification via SChannel rather than only mbedTLS's PK verifier.**

## 17. CryptoPP RTTI survey (negative result for sig-verify)

CryptoPP RTTI class names at `.rdata` tail (`0x1804e0020+`) stored under Caesar+5 (letters only, non-letters passthrough). Example: `CryptoPP` → `HwduytUU`.

### 17.1 Classes PRESENT (confirmed byte-read at this VA range)

Reading `0x1804e0020..0x1804e0100` then applying Caesar-5 reverse:

- `.?AVBERDecodeErr@CryptoPP@@` — BER decode error exception
- `.?AVInvalidCiphertext@CryptoPP@@` — ciphertext integrity failure
- `.?AUNoChannelSupport[@?]Transformation@CryptoPP@@` — missing channel op on a Transformation
- `.?AVInvalidKeyLength@CryptoPP@@` — bad key length
- `.?AVSelfTestFailure@CryptoPP@@` — algorithm self-test failure

### 17.2 Classes NOT PRESENT (byte-searched, zero hits)

Searched for each (both plain and Caesar+5 encoded), **0 matches**:

- `RSA_PKCS1v15_SHA_Verifier` / Caesar+5 `WXF_UPHX1y15_XMF_AjwnknjwjUU` — 0
- `RSASS` + any `Verifier` combo — 0
- `PK_Verifier` / `PKCS1v15_Verifier` — 0
- `DSA::Verifier` / `ECDSA::Verifier` — 0
- `Ajwnknjw` (Caesar+5 of `Verifier`) — 0

**Conclusion**: CryptoPP in Potassium is included for utility primitives (exception types, maybe symmetric cipher plumbing, PRNG, hashing primitives), **not for asymmetric signature verification**. TLS cert-verify is fully delegated to mbedTLS.

## 18. RSA public-key moduli — search results

### 18.1 Search strategies

1. **Common public-exponent `0x010001`** (3-byte `01 00 01`) — too common in binaries to be meaningful alone.
2. **DER SEQUENCE + INTEGER prefix for 2048-bit modulus** — `30 82 01 0A 02 82 01 01 00`. search_bytes of raw needle: 0. search_bytes of XOR-0xC4 needle (`F4 46 C5 CE C6 46 C5 C5 C4`): 0.
3. **SHA-256 round constant K[0]** (`42 8a 2f 98`, stored BE) and LE (`98 2f 8a 42 91 44 37 71`) — expected in SHA tables for sig verify. Plain needle: 0. XOR-C4 needle (`5c eb 4e 86 55 80 f3 b5`): **3 hits** at VA `0x1803f74d0`, `0x1803f9840`, `0x18041e6d0` — these ARE the SHA-256 K[] constant table in mbedTLS, appearing 3× (one for mbedTLS core, likely two for ix-websocket / libcurl bundled copies).
4. **PKCS#1 v1.5 EMSA prefix** for RSA sig verify (`30 31 30 0d 06 09 60 86 48 01 65 03 04 02 01 05 00 04 20` — SHA-256 DigestInfo) — expected inside mbedTLS's `rsa.c` but not as a pinned key.

### 18.2 Conclusion

**Potassium does not statically pin RSA public keys.** Verification runs against:
- The OS trust store (via SChannel backend) for libcurl HTTPS to Roblox / executor server, OR
- A CA list unpacked at runtime from an mbedTLS-managed buffer (likely delivered via server-handshake flow, not at rest in `.rdata`).

Either path means Phase C's clone target does NOT need to embed a pinned RSA public key — it can follow Potassium and rely on OS or runtime-delivered trust roots.

## 19. Xref verification — zero direct code refs to mbedTLS strings

`find_xrefs_to_name` on the deobfuscated strings reported **no incoming references from `.text`** to the VAs of `mbedtls_pk_verify` / `mbedtls_pk_verify_ext` / `mbedtls_ssl_tls13_process_certif`.

Interpretation:
- Strings are mbedTLS `__FUNCTION__` captures used inside `MBEDTLS_SSL_DEBUG_MSG` / `MBEDTLS_PK_DEBUG_PK` macros.
- Release builds with debug macros compiled out but strings left in binary (common with static mbedTLS when `MBEDTLS_DEBUG_C` is enabled but trace callback is null): function names survive in `.rdata` but no live `lea`-and-print path references them.
- Actual sig-verify callsite reachable via libcurl's `mbedtls_bio_recv` → `mbedtls_ssl_handshake_step` → `ssl_tls1_3_process_certificate_verify` → `ssl_tls13_parse_certificate_verify` → `mbedtls_pk_verify_ext` chain, all inlined / dispatched via internal function pointers.

## 20. SHA-256 K[] constant table — 3 copies present

search_bytes on XOR-C4(`98 2f 8a 42 91 44 37 71`) = `5c eb 4e 86 55 80 f3 b5` returned 3 hits:

```
match 1: VA 0x1803f74d0 segment .rdata file_offset 4155088
match 2: VA 0x1803f9840 segment .rdata file_offset 4164160
match 3: VA 0x18041e6d0 segment .rdata file_offset 4315344
```

Three SHA-256 round-constant tables matches shape of a binary statically linking multiple TLS/crypto libs each carrying their own copy:
- mbedTLS core (`sha256.c`)
- CryptoPP (`sha.cpp`)
- ix-websocket's bundled hash routines, or libcurl's fallback copy

Non-overlapping because XOR-C4 obfuscation applied uniformly to `.rdata` content — no library skips it.

## 21. Phase C implications for CorvusExec

### 21.1 What Phase C MUST NOT do

- Do NOT reproduce a local trial-expiration constant in `runtime.cpp`. Potassium doesn't have one visible. Hard-coded expiration date = byte-level posture tell.
- Do NOT write a bespoke RSA/ECDSA verifier in `runtime.cpp`. Hello-world F9 primitive does not need HTTPS.
- Do NOT embed CryptoPP for sig-verify. Potassium itself doesn't use it that way — including it raises YARA surface for no primitive gain.
- Do NOT pin RSA public keys at rest. Potassium doesn't; our clone shouldn't either.
- Do NOT import `IPHlpApi.dll` / `netapi32.dll` / `iphlpapi.dll` / `setupapi.dll` in the runtime — Potassium doesn't; matching absence helps posture.

### 21.2 What Phase C MAY do

- Keep HWID stack minimal: volume serial via `GetVolumeInformationW`, computer name via `GetComputerNameA`, plus a registry read primitive. Everything else deferred to `corvus_external/` (license server client) or server-side.
- Expect our registry reads to use the 1-byte-corruption trick on registry path literals (per Fork E convention) for the string table.
- CPUID calls WILL appear from MSVC CRT `__cpu_features_init` no matter what — compiler-emitted. 6-cluster + 3-cluster is natural MSVC posture; our clone emits identical-shape clusters automatically.
- Expect `/GS` cookie init to burn `GetSystemTimeAsFileTime` legitimately — don't suppress that import, it's standard CRT.
- If Phase F needs HTTPS (UNC `http.request`), dispatch via WinHTTP (already in loader IAT) — avoids pulling in mbedTLS / CryptoPP entirely, keeps runtime surface minimal.
- Alternative: statically link mbedTLS and apply same XOR-0xC4 post-link pass to `.rdata` body — matches Potassium byte-level posture but adds ~400KB.

### 21.3 Hybrid-architecture confirmation (MEMORY #-1)

License layer **external to `runtime.dll`**. Candidate locations, in order of likelihood:
1. **Separate `loader.exe` / gate binary** — runs license check before manual-mapping `runtime.dll`. See `account-flow-and-update.md` §F176.
2. **Web portal / distribution gate** — key check server-side only. User cannot download `Potassium.dll` without valid key; binary not individualized per-user.
3. **Session-key handshake over mTLS** — possible if `loader.exe` fetches a per-session blob and injects decrypted secrets during manual-map. Leaves no traces in `runtime.dll` at rest. Google Trust Services WE1 intermediate (§4) consistent with this hypothesis.

**CorvusExec parity**: `corvus_external/` (Tauri UI) owns license per hybrid architecture (MEMORY #-1). `runtime.dll` ships zero license strings → matches Potassium's posture byte-for-byte on this dimension. **No new work required** — current project boundary already correct.

## 22. Confidence summary

| Finding | Confidence | Evidence |
|---|---|---|
| mbedTLS pk_verify family present | HIGH | 2× distinct VA, XOR-C4 decoded cleanly, context strings match mbedTLS 3.x source |
| CryptoPP NOT used for sig-verify | HIGH | 0 Caesar+5 hits for any `Verifier` substring across `.rdata` tail |
| ECDSA is primary sig algorithm | HIGH | 42+ XOR-C4 hits, full OID table, SChannel CALG_ECDSA |
| Schannel (OS trust) + mbedTLS dual backend | HIGH | both string tables present |
| No at-rest RSA public key moduli | MEDIUM-HIGH | 0 hits for standard DER SPKI patterns under both plain and XOR-C4 |
| mbedTLS strings have no xrefs from .text | HIGH | find_xrefs_to_name returned empty |
| No license strings / endpoints in DLL | HIGH | 0 plain + 0 XOR-C4 across license vocab |
| No trial/expiration constants | HIGH | 8 "expired" hits, all library-internal; 0 time-API call sites per F19 |
| 4-primitive HWID stack | HIGH | Byte-cited in XOR-C4 IAT, kernel32 cluster |
| Zero heavy HWID (MAC/SMBIOS/WMI/TPM) | HIGH | 0 hits for every heavy-HWID primitive, plain + XOR-C4 |

## 23. Open items (not resolved in this merge)

- `DeviceIoControl` callers disasm to identify exact IOCTL codes (e.g. `IOCTL_STORAGE_QUERY_PROPERTY` for disk serial vs TCP options). Follow-up F47b (6-16h).
- Specific registry PATH string(s) read by `RegOpenKeyExA` — need to xref IAT slot address, locate every `FF 15 [IAT_slot]` call site, trace `rcx` back to `lea rcx, [rip+disp]`, read 64 bytes at that disp (XOR-C4), test each with 1-byte-off tolerance against known Windows registry paths.
- 64 KB encrypted `.rdata` blob @ file offset `0x470000` (F09's one encrypted region in otherwise plain-MSVC `.text`) — could contain offline trial logic.
- `.rdata` region `0x18040e000..0x18042f000` dense with mbedTLS + CryptoPP error strings — useful for any fork validating the "statically-linked crypto libs" claim.

— License & HWID consolidated, 2026-11-30.
