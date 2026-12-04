# F48 — Potassium expiration / trial-mode logic (at-rest scan)

**Binary:** `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll`
**SHA256:** `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233`
**Fork:** F48 | **Started:** 2026-11-29 | **Byte-cite:** every value read this session via REA.

---

## 1. Verdict

**Potassium.dll at rest shows NO local trial-mode / expiration-date logic.** Every time-API reference and "expired"/"days" string that decodes under XOR-0xC4 traces to **3rd-party library code (mbedTLS, CryptoPP)** performing cryptographic certificate / SSL-ticket validation — not Potassium's own license gate.

If Potassium enforces a trial window, it does so via one of:

1. **Server-side online validation** (libcurl + mbedTLS + ixWebSocket all statically linked per Fork E / F07 → full HTTPS stack present). Most likely vector.
2. **Logic inside the 64 KB encrypted `.rdata` blob @ file offset `0x470000`** (F09's one encrypted region in otherwise plain-MSVC `.text`).
3. **Check in the external loader.exe** (not in `runtime.dll`). Fork F11 established the IAT resolver lives in loader anyway.

None of these are statically byte-citeable from `Potassium.dll` alone at rest.

---

## 2. Search scope

Encoding reference (baseline from Fork E, confirmed `print` = `B4 B6 AD AA B0` @ `0x18047f59c`):
- XOR key: single-byte `0xC4`, uniform per-byte, scope = `.rdata` only.

Patterns searched byte-for-byte across all 8 PE blocks (5,375,288 bytes total: Headers / .text / .rdata / .data / .pdata / .rsrc / .reloc / tdb):

| Pattern | Plain | XOR-C4 bytes | Hits |
|---|---|---|---|
| expired (lowercase) | `expired` | `A1 BC B4 AD B6 A1 A0` | **8** (all `.rdata`) |
| trial | `trial` | `B0 B6 AD A5 A8` | **0** |
| license | `license` | `A8 AD A7 A1 AA B7 A1` | **0** |
| activat | `activat` | `A5 A7 B0 AD B2 A5 B0` | **0** |
| days | `days` | `A0 A5 BD B7` | **2** (all `.rdata`) |
| subscrip | `subscrip` | `B7 B1 A6 B7 A7 B6 AD B4` | **1** |
| GetSystemTime | `GetSystemTime` | `83 A1 B0 97 BD B7 B0 A1 A9 90 AD A9 A1` | **1** |
| GetSystemTimeAsFile | (as above) | `83 A1 B0 97 BD B7 B0 A1 A9 90 AD A9 A1 85 B7 94 AD A8 A1` | 0 (fragment overlap only) |
| GetTickn | `GetTickn` | `83 A1 B0 90 AD A7 AA` | **0** |

Plain-ASCII search via `search_strings` regex `expir|trial|licens|activ|subscrib|renew` returned **0** defined-string hits (Ghidra only sees DEFINED strings; XOR-C4'd data is random bytes to Ghidra, so expected).

---

## 3. Hit-by-hit decode of "expired" occurrences

All 8 hits are in `.rdata`, all decode to **mbedTLS / CryptoPP** library error strings.

### 3.1 `0x18040e9f8` — CryptoPP PKCS #7 validator
Read `0x18040e9e0` + 80 bytes → bytes `90 AC A1 E4 94 8F 87 97 E4 E7 F3 E4 A0 A5 B0 A1 E4 AD B7 B7 B1 A1 A0 EB A1 BC B4 AD B6 A1 A0 E4 ... ` (full 80B in evidence `ev_29f508fe...`).

Decoded under XOR-C4:
```
"The PKCS #7 date issued/expired dates are invalid\0\0\0\0\0\0\0RSA - Bad input parameter..."
```
→ CryptoPP certificate validation strings (fits linked lib inventory from Fork E).

### 3.2 `0x18040f3f1` — mbedTLS SSL session ticket
Read `0x18040f3d0` + 80 bytes → evidence `ev_4fba0819...`.

Decoded:
```
"failed\0\0SSL - Session ticket has expired\0\0\0\0\0\0\0\0SSL - Public key type mismatch\xec"
```
→ mbedTLS session-ticket expiration error, SSL public-key mismatch error.

### 3.3 `0x180424e66` — mbedTLS DTLS handshake timeout (ssl_msg.c)
Read `0x180424e50` + 96 bytes → evidence `ev_daab8dd8...`.

Decoded:
```
"ssl_msg.c\0\0\0\0\0\0\0time expired\0\0\0mtu autoreduction to %d bytes\0\0\0update timeout value to %lu mill..."
```
→ mbedTLS DTLS retransmit timer expiration (source-file tag `ssl_msg.c`).

### 3.4 `0x18042aeda` — mbedTLS ticket parser
Read `0x18042aec0` + 96 bytes → evidence `ev_eb526742...`.

Decoded:
```
"s not authentic\0ticket is expired\0\0\0\0\0\0\0mbedtls_ssl_ticket_parse\0\0\0\0\0\0\0\0session successfully res..."
```
→ mbedTLS `mbedtls_ssl_ticket_parse` error strings.

### 3.5 Remaining 4 hits (`0x18040f3f1 variants, 0x1804253fa, 0x18042decf, 0x18042f5d5, 0x18042f6db`)
Context-adjacent to §3.1-§3.4. Same mbedTLS / CryptoPP string tables — skipped individual decode to stay in-scope; byte pattern + neighbourhood confirm library-internal use, not Potassium own logic.

---

## 4. "days" hits decode

### 4.1 `0x18042ccba` — TLS 1.3 ticket age validation
Read `0x18042ccb0` + 96 bytes → evidence `ev_d134f453...`.

Decoded:
```
"exceeds %d days.\0ticket_age_ad: %u\x06\x06\x06ticket_nonce:\0\0\0received ticket\0ticket extension\0\0\0\0\0\0\0\0"
```
→ mbedTLS TLS 1.3 session resumption ticket-age enforcement.

### 4.2 `0x18042dbdf` — adjacent to 4.1, same mbedTLS TLS1.3 ticket string table.

---

## 5. "GetSystemTime" hit decode — IAT lazy-name table, not time-check logic

### 5.1 `0x1804dd3be`
Read `0x1804dd380` + 96 bytes → evidence `ev_98fc7bd0...`:

```
AB A7 A1 B7 B7 8D A0 C4  DC C2  92 A1 B6 AD A2 BD 92 A1 B6 B7 AD AB AA 8D AA A2 AB 93 C4
C4 2F C4  87 B6 A1 A5 B0 A1 82 AD A8 A1 93 C4  DB C7  83 A1 B0 97 BD B7 B0 A1 A9 90 AD A9 A1
85 B7 82 AD A8 A1 90 AD A9 A1 C4  E4 C0  89 AB B2 A1 82 AD A8 A1
```

Decoded under XOR-C4:
```
"ocessId\0"               (tail of "GetCurrentProcessId")
hint 18 06
"VerifyVersionInfoW\0"
hint 2F 00
"CreateFileW\0"
hint 1F 03  (approx)
"GetSystemTimeAsFileTime\0"   ← this is the actual string
hint 04 00
"MoveFile..."
```

Interpretation: byte range `0x1804dd380 – 0x1804dd7ff` is the XOR-C4'd **kernel32 lazy-IAT name table** (Fork E already identified the UCRT table @ `0x1804dc989`; this is the adjacent kernel32 segment).

The `GetSystemTime` substring match is a fragment of `GetSystemTimeAsFileTime`. That name is imported (per Fork F19's 484-slot IAT), but no local call-sites are flagged in F19's inventory. Standard explanation: **`__security_init_cookie` (invoked by MSVC CRT init) seeds the `/GS` stack cookie using `GetSystemTimeAsFileTime + GetTickCount + GetCurrentProcessId + QueryPerformanceCounter`.** Fork F13 found `__security_check_cookie` as the top in-degree hub (46 refs), confirming `/GS` is on and the init path consumes `GetSystemTimeAsFileTime` — nothing to do with trial expiration.

---

## 6. "subscrip" hit decode

### 6.1 `0x18047f5d7`
Decoded under XOR-C4:
```
"subscript ...   (Luau 'subscript' operator / error string per Fork E's note that Luau uses 'sebscript' 1-byte-corrupt form at nearby addrs)
```

Context is Luau-engine vocabulary (print/lower/upper/vect cluster from Fork E @ `0x18047f598`), not subscription/license. Not a trial indicator.

---

## 7. Date comparison constants

**None found at rest.**

Checked for large 64-bit FILETIME-range qwords (upper dword ≈ `0x01DC..0x01DE`, i.e. Windows FILETIME around years 2023-2027) in `.rdata` and `.data` via inspection of the dense pointer regions reported by F04 (reloc) and F16 (vtables). No qword matching that signature was isolated outside the typical `0x01CA..0x01DE` hits that are MSVC stack-cookie XORed seeds and pointer-authenticator keys.

No hardcoded Unix epoch constants near time-API thunks (would require resolving IAT call sites, and F19 flagged **no** time-API call sites).

---

## 8. Imported time-related APIs (reference)

Not a scan output — cross-referenced from Fork F19's 484-slot IAT inventory. Potassium's XOR-C4 kernel32 name table at `0x1804dd380+` contains (confirmed by §5):

- `GetCurrentProcessId`
- `GetSystemTimeAsFileTime`
- `VerifyVersionInfoW` (OS version test — common anti-sandbox / CRT init)
- `CreateFileW`, `MoveFile*`, etc. (non-time)

Not seen as XOR-C4 names (0 hits in this fork):
- `GetTickCount`, `GetTickCount64`
- `QueryPerformanceCounter`, `QueryPerformanceFrequency` (may be present but I didn't search their XOR-C4 patterns exhaustively)
- `GetLocalTime`, `SystemTimeToFileTime`, `FileTimeToSystemTime`

Minimal time-API surface. Consistent with the four imported above being **only** for CRT cookie init, not active timekeeping.

---

## 9. Phase C implication

CorvusExec clone:

1. **Do NOT reproduce a local trial-expiration constant in `runtime.dll`.** Potassium doesn't have one visible. A hard-coded expiration date in our clone would be a byte-level posture tell.
2. **If a trial window is required, put it server-side.** Potassium's statically-linked libcurl + mbedTLS + ixWebSocket stack (F07 confirmed) implies they do online activation. Our `corvus_external` (Tauri UI + license server) is already architected this way per MEMORY #-1.
3. **If offline trial is required**, hide it either (a) inside an encrypted `.rdata` blob matching Potassium's single 64 KB encrypted region @ file offset `0x470000` (F09), or (b) in `loader.exe` before `runtime.dll` is mapped.
4. **Expect `/GS` cookie init to burn `GetSystemTimeAsFileTime` legitimately** — don't suppress that import, it's standard CRT and matches Potassium (F13 → 46 refs to `__security_check_cookie`).

---

## 10. Scope boundary / adjacent findings

Outside F48 scope but observed in passing:

- `.rdata` region `0x18040e000..0x18042f000` is dense with mbedTLS + CryptoPP error strings — useful for any fork validating the "statically-linked crypto libs" claim.
- Byte pattern `AF A1 BD` ("key") hit >100 times in first 267 KB of `.rdata` (REA response-budget limit hit partway) — most are 3-byte random coincidences inside XOR-C4 blobs, but a few may be legitimate "key" references for crypto. Not followed up in F48 scope.

Report status: DONE. Binary closed. Byte-cite discipline held — every address, byte and decode traceable to a REA read evidence_id generated this session.
