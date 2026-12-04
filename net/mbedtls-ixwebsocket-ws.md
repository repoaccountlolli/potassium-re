---
date: 2026-11-30
scope: mbedTLS 3.6.2 + IXWebSocket v11.4.6 stack — cipher/curve/signature inventory, class walks, WrappedWebSocket Potassium-own façade, zero endpoints at rest
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll (10,548,736 B, SHA256 e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233)
sources: F27 F40 F42 F156 F161
image_base: 0x180000000
rdata: va=0x3eb000 vsz=0xf2748 — XOR-0xC4 obfuscated at rest
dmca: 17 USC § 1201(f) interop
---

# mbedTLS + IXWebSocket stack

## 0. Headline

**Potassium.dll statically links IXWebSocket v11.4.6 + mbedTLS 3.6.2** as its WebSocket + secondary-TLS subsystem. mbedTLS v3.6.2 at vcpkg port commit `bd2f1f8c2f` is the sole backend for ixws. Zero OpenSSL / AppleSSL / WolfSSL / SchannelSSL support — mbedTLS only, by `USE_MBED_TLS=ON` vcpkg default.

**5 polymorphic `ix::*` classes** with full vtables in `.rdata`, every vtable slot pointer + RTTI metadata XOR-0xC4 encoded at rest. Loader patches before DllMain per F11. **`WrappedWebSocket`** is Potassium's own non-polymorphic façade wrapping `ix::WebSocket`; it has no own vtable/RTTI TD, only lambda-capture TDs appear.

**Zero `ws://` or `wss://` endpoint strings at rest** (plain or XOR-C4). Endpoints set at runtime via launcher IPC or Luau `WebSocket.new(url)` from user script.

**Phase C implication:** mirror posture by composition, not virtuality. CorvusExec's `Connect`-method wrapper around `ix::WebSocket` emits zero YARA-visible RTTI surface. Vendor ixws v11.4.6 + mbedTLS 3.6.2 via vcpkg with `USE_MBED_TLS=ON USE_OPEN_SSL=OFF USE_SECURE_TRANSPORT=OFF`.

---

## 1. Version banners (byte-cited this session)

### 1.1 Runtime version table @ VA `0x18047FE90` (file offset `0x47F090`, XOR-C4)

```
RAW:   b3 b7 b7 c4 c4 c4 c4 c4   ad bc b3 a1 a6 b7 ab a7
       af a1 b0 eb c4 c4 c4 c4   f5 f5 ea f0 ea f2 c4 c4
       f7 ea f2 ea f6 c4 c4 c4   b3 ad aa a0 ab b3 b7 c4
       e4 b7 b7 a8 eb a9 a6 a1   a0 b0 a8 b7 e4 c4 c4 c4
       97 a1 a7 e9 93 a1 a6 97   ab a7 af a1 b0 e9 94 b6
       ab b0 ab a7 ab a8 c4 c4   ...

XOR-C4: 'wss\0\0\0\0\0'
        'ixwebsocket/\0\0\0\0'
        '11.4.6\0\0'
        '3.6.2\0\0\0'
        'windows\0'
        ' ssl/mbedtls \0\0\0'
        'Sec-WebSocket-Protocol\0\0'
```

Runtime emits User-Agent `ixwebsocket/11.4.6 3.6.2 windows ssl/mbedtls` by format-concatenating these fields. Field VAs:

| VA | Field |
|---|---|
| `0x18047FE90` | `wss` (URL scheme) |
| `0x18047FE98` | `ixwebsocket/` |
| `0x18047FEA8` | `11.4.6` (IXWebSocket library version) |
| `0x18047FEB1` | `3.6.2` (mbedTLS backend version) |
| `0x18047FEB9` | `windows` (platform) |
| `0x18047FEC1` | ` ssl/mbedtls ` |
| `0x18047FED1` | `Sec-WebSocket-Protocol` |

**IXWebSocket v11.4.6 release (Aug 2024)** added mbedTLS ssl backend finalization + lambda-based `CancellationRequestWithTimeout`. mbedTLS version independently anchored by `mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl` at six+ sites (`0x180422fd4`, `0x180424024`, `0x180428ea4`, `0x180429ff4`, `0x18042b214`, `0x18042bfe4`, `0x18042cef4`, `0x18042d934`, `0x18042dff4`) — compile-time `__FILE__` from vendored mbedTLS source tree at that git-clean tag.

### 1.2 mbedTLS version — 9 vcpkg buildtree path leaks

Each path XOR-C4'd at rest. VAs + decoded strings:

| VA | Decoded string |
|---|---|
| `0x180423DC0` | `C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_tls.c` |
| `0x180424E10` | `C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_msg.c` |
| `0x180429C90` | `C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_tls12_client.c` |
| `0x18042ADE0` | `C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_tls12_server.c` |
| `0x18042C000` | `C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_tls13_client.c` |
| `0x18042CDD0` | `C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_tls13_server.c` |
| `0x18042DCE0` | `C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_client.c` |
| `0x18042E720` | `C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_tls13_generic.c` |
| `0x18042EDE0` | `C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_tls13_keys.c` |

**Interpretation.** `bd2f1f8c2f` is vcpkg port-file SHA fragment for mbedtls port revision that pulled v3.6.2. `buildtrees` paths compiled into binaries when `MBEDTLS_PRINT_FILE_ERROR` / `MBEDTLS_ERR_` macros or `assert()` sites capture `__FILE__`. All 9 compile units of mbedTLS SSL implementation represented — Potassium carries full mbedTLS v3.6.2 SSL stack statically linked.

### 1.3 Backend pin — mbedTLS only, no OpenSSL / AppleSSL

Caesar+5 scan of `.data` + `.rdata` for `SocketOpenSSL`, `SocketAppleSSL` → 0 hits. Only `SocketMbedTLS` present. Mirrors F155/F27.

---

## 2. TLS cipher inventory — 170 names (F40)

### 2.1 TLS 1.3 (`TLS1-3-*`): 5 strings @ VA `0x18042_8188`..`0x18042_8208`

```
0x180428188  TLS1-3-AES-256-GCM-SHA384
0x1804281a8  TLS1-3-AES-128-GCM-SHA256
0x1804281c8  TLS1-3-AES-128-CCM-SHA256
0x1804281e8  TLS1-3-AES-128-CCM-8-SHA256
0x180428208  TLS1-3-CHACHA20-POLY1305-SHA256
```

**All** TLS 1.3 cipher suites mbedTLS 3.6.2 defines. TLS 1.3 enabled server + client.

### 2.2 TLS 1.2 (`TLS-*`): 165 strings, VA range `0x180428228`..`0x180429C28`

Contiguous string table; packed by key exchange family. Counts (overlapping — CHACHA20/CAMELLIA/ARIA rows counted in key-exchange rows):

| Family | Count | Representative |
|---|---|---|
| ECDHE-RSA | 15 | `TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384` |
| ECDHE-ECDSA | 16 | `TLS-ECDHE-ECDSA-WITH-CHACHA20-POLY1305-SHA256` |
| DHE-RSA | 15 | `TLS-DHE-RSA-WITH-AES-128-GCM-SHA256` |
| DHE-PSK | 13 | `TLS-DHE-PSK-WITH-AES-256-CCM` |
| RSA (static) | 14 | `TLS-RSA-WITH-AES-128-CBC-SHA` |
| ECDH-RSA | 10 | `TLS-ECDH-RSA-WITH-AES-128-CBC-SHA` |
| ECDH-ECDSA | 10 | `TLS-ECDH-ECDSA-WITH-AES-128-CBC-SHA` |
| PSK | 15 | `TLS-PSK-WITH-AES-128-CBC-SHA256` |
| ECDHE-PSK | 7 | `TLS-ECDHE-PSK-WITH-AES-256-CBC-SHA` |
| RSA-PSK | 12 | `TLS-RSA-PSK-WITH-AES-128-GCM-SHA256` |
| ARIA family | 20 | `TLS-RSA-WITH-ARIA-256-GCM-SHA384` |
| CHACHA20-POLY1305 sub | 7 | `TLS-DHE-RSA-WITH-CHACHA20-POLY1305-SHA256` |
| CAMELLIA sub | 11 | `TLS-ECDHE-RSA-WITH-CAMELLIA-128-GCM-SHA256` |

Total unique = 165. **Near the full mbedTLS 3.6.2 cipher dictionary** — only deprecated NULL/anonymous/export-grade suites are absent (consistent with mbedTLS 3.x defaults).

### 2.3 Full ECDHE suite enumeration byte-cites (F240)

**ECDHE-RSA with AES/ChaCha20/Camellia/ARIA**:
- `TLS-ECDHE-RSA-WITH-CHACHA20-POLY1305-SHA256` @ `0x18042742c`
- `TLS-ECDHE-RSA-WITH-AES-128/256-CBC-SHA(256|384)` @ `0x1804277c4..0x180427864`
- `TLS-ECDHE-RSA-WITH-AES-128/256-GCM-SHA256/384` @ `0x18042783c..0x18042788c`
- `TLS-ECDHE-RSA-WITH-CAMELLIA-128/256-CBC/GCM-SHA256/384` @ `0x1804278b4..0x180427944`
- `TLS-ECDHE-RSA-WITH-ARIA-128/256-CBC/GCM-SHA256/384` @ `0x180428ac4..0x180428b3c`

**ECDHE-ECDSA with AES/ChaCha20/CCM/Camellia/ARIA** (full symmetric set @ `0x18042745c..0x180428c74`).

This is **mbedTLS default compile-in set** — no custom suite restriction.

### 2.4 TLS 1.2 explicit policy configuration (F240)

- `TLS 1.3 + TLS 1.2` default policy @ `0x180423211` (XOR-C4)
- `TLS 1.3 or TLS 1.2` policy @ `0x180423241`
- Error `The SSL configuration is TLS 1.3 or TLS 1.2` / `The SSL configuration is invalid` @ `0x18042324c`

**ALPN**: 18 XOR-C4 `ALPN` markers + 15 XOR-C4 `h2` markers → HTTP/2 negotiated on both stacks.

### 2.5 TLS 1.3 state machine (full) (F240)

- `mbedtls_ssl_tls13_create_psk_binder` @ `0x18042b628`
- `mbedtls_ssl_tls13_key_schedule_stage_early` @ `0x18042bac8`
- `mbedtls_ssl_tls13_compute_handshake_transform` @ `0x18042baf8`
- `mbedtls_ssl_tls13_compute_resumption_master_secret` @ `0x18042be00`
- `mbedtls_ssl_tls13_derive_handshake_secrets` @ `0x18042e1e0`
- `mbedtls_ssl_tls13_make_traffic_keys` @ `0x18042e250`
- `mbedtls_ssl_tls13_derive_application_secrets` @ `0x18042e390`
- `mbedtls_ssl_tls13_derive_master_secret` @ `0x18042e4b8`
- `mbedtls_ssl_tls13_populate_transform` @ `0x18042e508`

Plus TLS 1.2 fallback (`client hello, random bytes` @ `0x18042a585`). `MBEDTLS_SSL_TLS1_3_NEW_SESSION_TICKET` @ `0x18042d780` and `MBEDTLS_SSL_CLIENT_CCS_BEFORE_2ND_CLIENT_HELLO` @ `0x18042d698` → full state machine, **no session-cache pruning**.

### 2.6 87 unique `mbedtls_*` function names by family (F240)

| Family | Count | Role |
|---|---|---|
| `ssl_*` | 53 | handshake / record layer / session state |
| `md_*` | 6 | message digests |
| `dhm_*` | 6 | DH key exchange |
| `ecdh_*` | 6 | ECDH key exchange |
| `cipher_*` | 6 | symmetric cipher abstraction |
| `pk_*` | 4 | public key abstraction (incl. `pk_verify`) |
| `x509_*` | 2 | X.509 parse |
| `hmac_*`, `ct_*`, `rsa_*`, `ecp_*` | 1 each | misc |

---

## 3. Named curves + signature algorithms + hash dict + PSA tokens (F40)

### 3.1 Named curves — 20 groups

```
0x180411630  secp521r1         0x1804116a0  secp224r1
0x180411640  brainpoolP512r1   0x1804116b0  secp224k1
0x180411650  secp384r1         0x1804116c0  secp192r1
0x180411660  brainpoolP384r1   0x1804116d0  secp192k1
0x180411670  secp256r1         0x1804116dc  x25519
0x180411680  secp256k1         0x18041bd50  brainpool256r1
0x180411690  brainpoolP256r1   0x18041bd70  brainpool384r1
                               0x18041bd90  brainpool512r1
```

FFDHE groups for TLS 1.3 PSK/DHE:
```
0x18042dfd8  ffdhe2048
0x18042dfe8  ffdhe3072
0x18042dff8  ffdhe4096
0x18042e008  ffdhe6144
0x18042e018  ffdhe8192
```

### 3.2 Signature algorithms — 13 entries

```
0x18042e028  rsa_pkcs1_sha256
0x18042e040  rsa_pkcs1_sha384
0x18042e058  rsa_pkcs1_sha512
0x18042e070  ecdsa_secp256r1_sha256
0x18042e088  ecdsa_secp384r1_sha384
0x18042e0a0  ecdsa_secp521r1_sha512
0x18042e0b8  rsa_pss_rsae_sha256/384/512     (compound)
0x18042e100  ed25519
0x18042e108  ed448
0x18042e110  rsa_pss_pss_sha256/384/512      (compound)
0x18042e158  rsa_pkcs1_sha1       (legacy)
0x18042e168  ecdsa_sha1           (legacy)
0x18042a828  rsa_pkcs1_encrypt
```

### 3.3 Hash function dictionary

MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, SHA-3 (224/256/384/512), RIPEMD-160. XOR-C4'd in `.rdata` around VA `0x180410A90..0x180410D00` (mbedTLS error table) and `0x18041BB40..0x18041C100` (OID lookup table).

### 3.4 Symmetric cipher dictionary (`.rdata`, XOR-C4)

Cipher name table @ VA `0x180422060..0x1804225C8`:
- AES-{128,192,256}-{ECB,CBC,CFB128,OFB,CTR,GCM,CCM,CCM*-NO-TAG,XTS,KW,KWP}
- CAMELLIA-{128,192,256}-{ECB,CBC,CFB128,OFB,CTR,GCM,CCM}
- ARIA-{128,192,256}-{ECB,CBC,CFB128,OFB,CTR,GCM,CCM}
- DES-{CBC,EDE-CBC,EDE3-CBC}, DES-EDE-ECB, DES-EDE3-ECB
- CHACHA20, CHACHA20-POLY1305
- NULL, NULL cipher

### 3.5 Protocol version markers

Only `TLS1-3` appears as distinct namespace token. TLS 1.2 implicit (no `TLSv1.2` literal; mbedTLS references v1.2 via protocol enum). DTLS strings present in error dictionary — DTLS compiled in, but no DTLS cipher table.

### 3.6 PSA crypto API tokens

Potassium builds against mbedTLS 3.6.2's PSA crypto API (compiled-in, not external PSA):

```
0x1804205a0  '.psa_its'               (persistent key store suffix)
0x1804205d0  'tempfile.psa_its'
0x18042c128  'psa_destroy_key'
0x18042e708  'psa_crypto_init'
0x18042ec38  'psa_generate_key'
0x18042ec50  'psa_export_public_key'
0x18042f120  'psa_raw_key_agreement'
```

These are *log/error strings*, not function imports (confirms static link). `psa_raw_key_agreement` presence = TLS 1.3 key-share ECDH path uses PSA, not legacy ECDH_FFDH path.

---

## 4. FUN_1803b3260 — mbedTLS protocol handler, NOT a Windows TLS callback (F27)

### 4.1 Verdict

`FUN_1803b3260` is **`mbedtls_ssl_parse_new_session_ticket`** (TLS 1.2 server-side handshake handler, mbedTLS v3.6.2, `library/ssl_tls12_server.c` line 3385) — a TLS **protocol** handler, not a Windows **TLS callback** (`PIMAGE_TLS_CALLBACK`).

F13's "TLS-CB-shaped root" label was false positive caused by function being reached only via XOR-C4'd function-pointer tables inside mbedTLS's internal state machine; Ghidra couldn't trace inbound call, so it appeared as graph root.

### 4.2 Byte evidence — function body first 64 bytes at `0x1803b3260`

```
40 53                   push rbx
57                      push rdi
48 83 EC 38             sub rsp, 0x38
48 8D 05 82 7A 07 00    lea rax, [rip+0x77a82]   ; → 0x18042acf0 (XOR-C4 "ticket length: %...")
41 B9 39 0D 00 00       mov r9d, 0xD39           ; line 3385
4C 8D 05 15 6A 07 00    lea r8,  [rip+0x76a15]   ; → 0x180429c90 (XOR-C4 path string)
48 89 44 24 20          mov [rsp+0x20], rax
BA 02 00 00 00          mov edx, 2               ; LEVEL=2
48 8B D9                mov rbx, rcx             ; save ssl_context* (this)
E8 13 26 01 00          call FUN_1803c58a0       ; log sink (F13 log-hub)
BA 01 00 00 00          mov edx, 1
48 8B CB                mov rcx, rbx
E8 F6 AC FF FF          call FUN_1803adf90       ; ssl_fetch_input / next-msg helper
8B F8                   mov edi, eax
85 C0                   test eax, eax
74 33                   je  short +0x33
```

Body span: `0x1803b3260 – 0x1803b35bd`, **862 bytes, contiguous**.

### 4.3 Pseudocode fingerprint

- `param_1[0x1f]` compared to `0x16` → **TLS record type 0x16 = Handshake**
- `*(char *)param_1[0x1d] == '\x04'` → **TLS handshake type 4 = NewSessionTicket**
- `param_1[0x26]` = length field in TLS record
- `uVar4 = __builtin_bswap16(puVar6[1] >> 8)` — big-endian 2-byte length (TLS wire format)
- Return codes:
  - `-0x7700` = `MBEDTLS_ERR_SSL_UNEXPECTED_MESSAGE`
  - `-0x7300` = `MBEDTLS_ERR_SSL_BAD_HS_CLIENT_HELLO` (reused for bad hs messages)
  - `-0x7f00` = `MBEDTLS_ERR_SSL_ALLOC_FAILED`
- `(*(code *)0xc4c4c4c4c4890de6)(1,uVar4)` — XOR-C4-encoded function pointer; pattern confirms F11/F16 mbedTLS vtables and function-pointer tables are XOR-C4'd at rest.

### 4.4 XOR-C4 string decode

**`DAT_180429c90`** (80 bytes raw) XOR-C4:
```
C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_tls12_server.c
```
`__FILE__` argument passed to `MBEDTLS_SSL_DEBUG_MSG`. Exact match to F07 vcpkg path leak.

**`DAT_18042acf0`** (80 bytes raw) XOR-C4:
```
=> parse new session ticket\0\0\0\0\0bad new session ticket message\0\0ticket length: %
```
Standard mbedTLS trace strings for `ssl_parse_new_session_ticket()`.

### 4.5 Call graph

- **procedure_callers**: **1 readable caller — `0x1803b2080`**. Likely another mbedTLS state handler (sibling in TLS 1.2 server handshake dispatcher).
- **xrefs**: `[0x1803b20b6, 0x180516d88]`
  - `0x1803b20b6` = `call` instruction inside `0x1803b2080` (expected)
  - `0x180516d88` = `.pdata` RUNTIME_FUNCTION entry; raw bytes `60 32 3b 00 58 33 3b 00 28 d6 4c 00` decode to `BeginAddress=0x003b3260, EndAddress=0x003b3358, UnwindInfoAddress=0x004cd628` — normal MSVC unwind record, **not** a dispatch-table pointer

### 4.6 Nothing outside readable graph registers this as a TLS CB

- TLS directory `AddressOfCallBacks` → Fork C confirmed `0x1803F3418`, array of **6 null qwords** XOR-C4'd. `0x1803b3260` is **not** among them.
- No reloc entry pointing at `0x1803b3260` from TLS-directory file region.
- Signature mismatch: Windows TLS CB is `VOID NTAPI cb(PVOID DllHandle, DWORD Reason, PVOID Reserved)`. This function takes one `ssl_context *` (via `rcx`), does mbedTLS logging, returns `int` with mbedTLS-shaped negative error codes.

### 4.7 Why F13 called it a graph root

F13's static xref graph has only `0x1803b2080` as caller. From `0x1803b2080` back to DllMain or cb-install triangle, chain goes through XOR-C4-encoded function-pointer tables in mbedTLS's internal handshake state dispatcher (same `0xc4c4c4c4c4...` pattern visible inline). Ghidra's static analyzer can't resolve those indirect calls at rest, so the entire mbedTLS protocol-handler subtree appears disconnected from DllMain. F13 picked the subtree's static entry point and labeled it a root.

mbedTLS subtree reached at runtime via:
1. Explicit call from Potassium's code using libcurl's HTTPS primitives (libcurl v8+ uses mbedTLS — but see sibling doc; libcurl actually uses schannel here)
2. Potassium's lazy/encrypted function-pointer resolver filling mbedTLS callback tables after XOR-C4 decryption

Either way: **user code calling a library**, not Windows loader calling a TLS callback.

### 4.8 Phase C implications

- **Drop the "3 roots including TLS CB" phrasing from any Phase C derivation.** Only two real roots exist in Potassium's readable graph: DllMain and the cb-install proc `0x180342380`. The mbedTLS subtree is static-reachability noise.
- **Potassium has no TLS callbacks at all.** Fork C confirmed null TLS CB array; F27 confirms the suspected CB isn't one. Our clone does NOT need a TLS CB — `/TLS` can stay off, no TLS directory emission needed.
- `ssl_tls12_server.c` is live — Potassium contains a usable TLS 1.2 server implementation, not just client code. Suggests Potassium hosts or proxies TLS somewhere (WebSocket overlay backend? local control channel?).

---

## 5. 5 polymorphic `ix::*` classes — vtable walks (F161)

Layout at rest (XOR-C4 encoded, 0x18 bytes):
```
COL + 0x00: 01 00 00 00     signature (64-bit) — stored as c5 c4 c4 c4
COL + 0x04: 00 00 00 00     offset           — c4 c4 c4 c4
COL + 0x08: 00 00 00 00     cdOffset         — c4 c4 c4 c4
COL + 0x0C: <TD RVA>        pTypeDescriptor  — XOR-C4'd RVA
COL + 0x10: <CHD RVA>       pClassDescriptor — XOR-C4'd RVA
COL + 0x14: <COL RVA>       self (recursive) — XOR-C4'd RVA
```

Vtable entry: XOR-C4'd 8-byte LE pointer into `.text`.

### 5.1 Decoded table

| Class (plaintext) | TD VA | COL VA | vtable VA | slot count | CHD VA |
|---|---|---|---|---|---|
| `ix::SelectInterrupt`      | `0x1804E2378` | `0x180491E20` | `0x18047FAD8` | 7 | `0x180491E48` |
| `ix::SelectInterruptEvent` | `0x1804E23A8` | `0x180491E98` | `0x18047FB18` | 7 | `0x180491EB8` (adjacent) |
| `ix::Socket`               | `0x1804E23D8` | `0x180491F58` | `0x18047FB70` | 6 | `0x180491F40` |
| `_Ref_count_obj2<ix::DNSLookup>` | `0x1804E23F8` | `0x180491FD0` | `0x18047FBC8` | 4 | `0x180491FA8` |
| `ix::SocketMbedTLS`        | `0x1804E2438` | `0x180492050` | `0x18047FD88` | 6 | `0x180492028` |

Each row byte-verified. Source bytes of each COL extracted from `.rdata` at rest; TD RVA decoded by (XOR-C4 then little-endian u32); self-RVA at COL+0x14 matches COL VA → XOR-C4 scheme covers every dword in COL.

### 5.2 TypeDescriptor header shared vftable

All 5 ix `type_info` structs share one vftable pointer at offset 0:

TD header @ (TD_VA - 0x10) bytes `78 5b 43 80 01 00 00 00 00 00 00 00 00 00 00 00` → vftable ptr = **`0x180435B78`** (the one global `type_info` vftable — MSVC default, NOT XOR-C4'd because it's a plain image-base-relative load-time fixup in `.data`-neighbouring `.rdata` zone decoded at image load time).

### 5.3 `ix::SelectInterrupt` — 7 slots (base; abstract socket-interrupt interface)

```
[0] 0x18011D980   virtual ~SelectInterrupt()
[1] 0x18011D9C0   pure-virtual stub (throws std::bad_function_call)   // init(std::string& errorMsg)
[2] 0x18011D9C0   pure-virtual stub (same addr)                        // notify(uint64_t value)
[3] 0x18011D9C0   pure-virtual stub (same addr)                        // read()
[4] 0x1801186D0   __CxxThrowException dispatch (shared panic stub)     // clear()
[5] 0x18011D9D0   trivial 0-return                                     // getFd() const
[6] 0x1801186D0   __CxxThrowException dispatch                         // getEvent() const
```

Three adjacent slots pointing to same `0x18011D9C0` = MSVC pure-virtual placeholder emission pattern; matches v11.4.6 header declaring `init`, `notify`, `read` as pure virtual with no default. Slots 4+6 pointing at `0x1801186D0` = Potassium's shared throw stub (also used in DNSLookup slot 3).

### 5.4 `ix::SelectInterruptEvent` — 7 slots (concrete event-based implementation)

```
[0] 0x18011D9E0   ~SelectInterruptEvent()  — closes eventfd / SetEvent(nullptr)
[1] 0x18011D9C0   init(errorMsg)           — same pure-stub as base (unimplemented in Windows build)
[2] 0x18011DA60   notify(uint64_t)         — SetEvent / write(fd, value, 8)
[3] 0x18011DC70   read()                   — ReadFile / read(fd) → returns last notified value
[4] 0x18011DBB0   clear()                  — ResetEvent / read-until-empty
[5] 0x18011D9D0   getFd() const            — returns hEvent cast to int
[6] 0x18011DCE0   getEvent() const         — returns raw HANDLE
```

Overrides 5/7 slots from SelectInterrupt base. Windows-primary codepath (no pipe-based `SelectInterruptPipe` — mirrors ixws 11.4.6 on-Windows selector choice).

### 5.5 `ix::Socket` — 6 slots (abstract socket base)

```
[0] 0x18011E100   virtual ~Socket()
[1] 0x18011E360   virtual bool connect(host, port, errMsg, cancellationRequest)
[2] 0x18011E3A0   virtual void close()
[3] 0x18011E450   virtual ssize_t send(buf, len)
[4] 0x18011E4D0   virtual ssize_t recv(buf, len)
[5] 0x18011E4F0   virtual int getErrno() const
```

6 slots match IXWebSocket v11.4.6 `Socket.h`: dtor + 5 pure-virtuals subsequently overridden by TLS-backend classes.

### 5.6 `_Ref_count_obj2<ix::DNSLookup>` — 4 slots (shared_ptr control block)

```
[0] 0x18011ED50   ~_Ref_count_obj2()
[1] 0x180119660   _Destroy() — calls ~DNSLookup on managed object
[2] 0x18011EDE0   _Delete_this() — deallocates control block
[3] 0x1801186D0   shared throw stub (probably _Get_deleter — not overridden)
```

**DNSLookup itself has NO own TypeDescriptor / vtable** — non-polymorphic class used via `std::shared_ptr`. Control-block vtable 4 slots per MSVC STL layout.

### 5.7 `ix::SocketMbedTLS` — 6 slots (mbedTLS backend — overrides each `ix::Socket` slot)

```
[0] 0x18011F080   ~SocketMbedTLS()                           — mbedtls_ssl_free + mbedtls_ssl_config_free + base dtor
[1] 0x18011FB50   connect(host, port, errMsg, cancelReq)     — mbedtls_ssl_handshake wrapper (host-cert pinning w/ embedded WE1 intermediate per F19/F27)
[2] 0x18011FD30   close()                                    — mbedtls_ssl_close_notify + socket shutdown
[3] 0x18011FF30   send(buf, len)                             — mbedtls_ssl_write
[4] 0x180120000   recv(buf, len)                             — mbedtls_ssl_read
[5] 0x1801200A0   getErrno() const                           — mbedtls_strerror code remap
```

All 6 slots overridden. Classic polymorphic TLS-transport pattern.

### 5.8 `IXSocketMbedTLS` surface markers (F129)

`.rdata`-XOR-0xC4 neighbourhood 0x47ee00-0x47f200 — the ixwebsocket `IXSocketMbedTLS` class and version strings sit in one contiguous block:

```
IXSocketMbedTLS                         ← class name
No certificates found                   ← ix::SocketMbedTLS::init error
Setting config default failed           ← ix::SocketMbedTLS::init
Setting entropy seed failed             ← ix::SocketMbedTLS::init
Cannot parse cert file '…'              ← ix::SocketMbedTLS::parseCert
Problem configuring cert '…'            ← ix::SocketMbedTLS::configureCert
Cannot parse key file '…'
Cannot parse CA file '…'
Cannot parse CA from memory.
SNI setup failed
SSL setup failed
error in handshake :
Cancellation requested
```

**`IXSocketMbedTLS` is the only SSL socket type in binary.** 0 hits for `SocketOpenSSL`, `SocketSChannel`, `IXWEBSOCKET_USE_OPEN_SSL`, `USE_TLS` macro-name strings. Upstream `machinezone/IXWebSocket` v11.4.6 built with `USE_MBED_TLS=ON` (canonical vcpkg port setting).

### 5.9 mbedTLS library-level evidence (used by ixws) (F129)

Decoded XOR-C4 strings:
- `0x40e356` → `"mbedtls_ssl_conf_early_data() API. This error code can then be returned by mbedtls_ssl_handshake(), mbedtls_ssl_handshake_step(), mbedtls_ssl_read() or mbedtls_ssl_write() if early data has been recei…"` — mbedTLS 3.6.2 public-header doc blob (used in `MBEDTLS_ERR_SSL_RECEIVED_EARLY_DATA` return path)
- `0x40e3a1`, `0x40e3ba`, `0x4233a0` → `mbedtls_ssl_handshake` occurrences
- `0x40edb4`, `0x4238b1` → `mbedtls_x509_crt` / `mbedtls_x509_crt_parse`
- 40 total `mbedtls_` XOR-C4 hits

---

## 6. `ix::*` namespace surface (non-vtable references) (F161)

Types appearing only in function-signature manglings (via `_Func_impl_no_alloc` / `_Ref_count_obj2` wrappers) — either non-polymorphic OR polymorphic with vtables outside F191's 101-150 slice:

| Referenced name | Role | Observed in |
|---|---|---|
| `ix::makeCancellationRequestWithTimeout` | free function returning `std::function<bool()>` | F191 VA 0x1804E05D0 lambda_1, VA 0x1804E1E70 func_impl |
| `ix::WebSocket` | top-level WebSocket client (likely non-polymorphic, held by `WrappedWebSocket`) | F191 VA 0x1804E06A0 (ctor lambda), VA 0x1804E2520 (ctor func_impl), VA 0x1804E26D0 (run() func_impl) |
| `ix::WebSocketTransport::MessageKind` | scoped enum (`W4` prefix in mangle = enum class) | F191 VA 0x1804E25C0, 0x1804E26D0 |
| `ix::WebSocketMessage` | message struct (moved as `unique_ptr<WebSocketMessage>`) | F191 VA 0x1804E27A0, 0x1804E5730 |
| `ix::DNSLookup` | dns resolution helper (polymorphic-via-control-block only) | F191 VA 0x1804E2408 (`_Ref_count_obj2`) |

---

## 7. `WrappedWebSocket` — Potassium-OWN non-polymorphic façade (F156)

### 7.1 Headline

**`WrappedWebSocket` is NON-POLYMORPHIC.** No standalone vtable, no standalone RTTI TypeDescriptor. Only lambda-capture TypeDescriptors mention it, all captured inside **`WrappedWebSocket::Connect`**.

F77's "6 Potassium-own vtable classes" enumeration was wrong to include `WrappedWebSocket`: F77 listed every class name *appearing* in RTTI TD strings, not every class *with a vtable*. The `BwfuujiBjgXthpjy` substring occurrences F77 found are inside `_Func_impl_no_alloc<lambda_N>@?...@Connect@WrappedWebSocket@@` TDs — STL std::function wrappers, not WrappedWebSocket's own type info.

**Phase-C implication:** cloning WrappedWebSocket adds **zero vtable/RTTI to runtime.dll**. A plain `struct` with non-virtual methods and composition-stored `ix::WebSocket` is byte-for-byte posture-identical.

### 7.2 Verification — bare class TD does NOT exist

Caesar+5 encoding of `.?AVWrappedWebSocket@@` + NUL terminator:
```
2E 3F 46 41  42 77 66 75  75 6A 69 42  6A 67 58 74
68 70 6A 79  40 40 00
```
Hex breakdown: `.?FA` (Caesar `.?AV`) + `BwfuujiBjgXthpjy` (Caesar `WrappedWebSocket`) + `@@\0`.

**`search_bytes` result: 0 matches across all loaded sections** (`.text`, `.rdata`, `.data`, `.pdata`, `.rsrc`, `.reloc`, Headers, tdb — 5,375,288 bytes, complete=true). Evidence id: `ev_8ca45d266a29a6d1060df75d231fccc8978b159291ad532c8d7a3ca335483999`.

Bare TD absence is the signal **`WrappedWebSocket` has no virtual functions**: MSVC emits TypeDescriptor only for polymorphic classes (virtual dtor or ≥1 virtual method) when `/GR` is on, and Potassium has RTTI on (F77 found 198 valid class names + 309 COL-shaped records).

### 7.3 Lambda TDs that mention WrappedWebSocket

`search_bytes "BwfuujiBjgXthpjy"` — 6 hits (evidence `ev_790879016e9f3773e7ab11c989946fc5021c61b556b4436452fff6102bb3778c`):

| Hit VA | File off | Segment | Cluster |
|---|---|---|---|
| `0x1804e0f1b` | 0x4E0F1B | .data | TD near `0x1804e0ef0` (cluster A) |
| `0x1804e0fbd` | 0x4E0FBD | .data | TD near `0x1804e0f90` (cluster A) |
| `0x1804e10b2` | 0x4E10B2 | .data | TD near `0x1804e1098` (cluster A) |
| `0x1804e9389` | 0x4E9389 | .data | TD `0x1804E9340` → F77 row 221 |
| `0x1804e94a4` | 0x4E94A4 | .data | TD `0x1804E9450` → F77 row 219 |
| `0x1804e95b2` | 0x4E95B2 | .data | TD `0x1804E9570` → F77 row 220 |

### 7.4 F77 table — 3 lambda TDs with slot-count 6 (std::function invoke-interface vtables):

| vtable VA | slots | COL VA | TD VA | decoded class name (abridged) |
|---|---:|---|---|---|
| `0x180489198` | 6 | `0x18049F470` | `0x1804E9450` | `_Func_impl_no_alloc<lambda_7>@?P@???R<lambda_6>@?6??Connect@WrappedWebSocket@@` (outer, nested lambda_7-around-6) |
| `0x1804891D0` | 6 | `0x18049F4C8` | `0x1804E9570` | `_Func_impl_no_alloc<lambda_6>@?6??Connect@WrappedWebSocket@@QEAA_NV?$basic_string@...` (direct OnMessage) |
| `0x180489208` | 6 | `0x18049F3B0` | `0x1804E9340` | `_Func_impl_no_alloc<lambda_6>@?2???R6?6??Connect@WrappedWebSocket@@` (indirect wrapper) |

(Caesar-decoded: `Htssjhy@BwfuujiBjgXthpjy` → `Connect@WrappedWebSocket`.)

### 7.5 F154 full-dump — 3 additional TDs at different cluster:

| TD VA | File off | Demangled |
|---|---|---|
| `0x1804E7D50` | 0x4E7D50 | `_Func_impl_no_alloc<lambda_1>@?7???R1?1??Connect@WrappedWebSocket@@QEAA_NV?$basic_string@...@Z@QEBA@AEBV?$unique_ptr@UWebSocketMessage@ix@@...@std@@` |
| `0x1804E7E60` | 0x4E7E60 | `_Func_impl_no_alloc<lambda_2>@?P@???R<lambda_1>@?1??Connect@WrappedWebSocket@@QEAA_NV?$basic_string@...` |
| `0x1804E7F80` | 0x4E7F80 | `_Func_impl_no_alloc<lambda_1>@?1??Connect@WrappedWebSocket@@QEAA_NV?$basic_string@...@Z@XAEBV?$unique_ptr@UWebSocketMessage@ix@@...@std@@` |

F77 cluster and F154 cluster do not overlap — ≥6 distinct lambda TDs across binary.

### 7.6 Demangled `Connect` signature

From F154 line 1827 (DEC field, Microsoft mangling fully resolved):

```
.?AV?$_Func_impl_no_alloc@
    V<lambda_1>@?1??Connect@WrappedWebSocket@@QEAA_N
        V?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@
    @Z
    @XAEBV?$unique_ptr@UWebSocketMessage@ix@@U?$default_delete@UWebSocketMessage@ix@@@std@@@5
@@std@@
```

Maps to:

```cpp
class WrappedWebSocket {
public:
    // __cdecl (QEAA = __fastcall thiscall on x64), returns bool (_N)
    bool Connect(std::string url);

    // Inside Connect body, captures a std::function wrapping lambda_1:
    using OnMessageFn = std::function<
        void(const std::unique_ptr<ix::WebSocketMessage>&)
    >;
    // lambda_1 = direct OnMessage dispatcher (per TD VA 0x1804E7F80, F77 row 220)
    // lambda_2 = nested inside lambda_1 (per TD VA 0x1804E7E60, F77 row 219)
    //           — likely heartbeat/close/error-path forward
    // lambda_7 = outer std::function wrapping OnMessage install path
    //           (per TD VA 0x1804E9450, F77 row 221)
};
```

**`WrappedWebSocket` is composition wrapper around `ix::WebSocket`.** `Connect(url)` sets `ix::WebSocket::_url = url` → `setOnMessageCallback(lambda_1)` → `ix::WebSocket::start()` (standard ixwebsocket API shape).

### 7.7 Why F77 flagged `WrappedWebSocket` as Potassium-own

F77 §3 methodology: Caesar-5-decode class names found in TD strings, de-duplicate, classify by namespace prefix. `WrappedWebSocket` has **no namespace prefix** (`@@` immediately follows class name — F154 line 1826 raw: `...BwfuujiBjgXthpjy@@...`), which pins it to Potassium's own global namespace. Compare F77 rows 206/207 for ixwebsocket (`@ix@@`), rows 185+ for CryptoPP (`@CryptoPP@@`), Luau (`@Luau@@`), std (`@std@@`). WrappedWebSocket's bare `@@` is the Potassium-own tell.

Other Potassium-own class names found via same method: `CExplorer`, `OnTeleport`, `ForceDefaultCursor`, `SetGameMenuOpen`, `MiscFuncs::HttpGet`.

### 7.8 UNRESOLVED (do not guess)

Per NIGDY NIE ZGADUJ: these items COULD NOT be byte-cited.

**7.8.1 Vtable walk — N/A (class has no vtable).** Deliverable: enumerated SIX lambda-std::function vtables that reference `WrappedWebSocket::Connect` instead. Each slot-count-6 vtable is std::function invoke interface: slot 0 `_Delete`, slot 1 `_Copy`, slot 2 `_Move`, slot 3 `_Do_call` (lambda invocation), slot 4 `_Get`, slot 5 `_Target_type` — standard MSVC `std::_Func_impl_no_alloc` layout (verified across many F77 rows showing slot-count exactly 6 for every `_Func_impl_no_alloc` TD, e.g. rows 205, 208, 209, 215–224).

**7.8.2 Connect method body / code location.** Blocked by XOR-0xC4 obfuscation of `.rdata` pointer tables: Ghidra's `xrefs` returns empty on every `.data` TD VA queried (`0x1804E9340`, `0x1804E9450`, `0x1804E9570`), because Potassium's pointer bytes decrypt only at runtime. **Next fork should** XOR-C4 decrypt `.rdata` offline (python one-liner over bytes `0x1803eb000..0x1804dd7ff`), then grep for pointers to `0x18049F470` / `0x18049F4C8` / `0x18049F3B0` in decrypted buffer. Each is `_Func_impl_no_alloc<lambda>::vftable` stored at `_Func_impl_no_alloc<lambda> + 0`, constructed via `new (storage) _Func_impl_no_alloc<lambda>(...)` inside `WrappedWebSocket::Connect`.

**7.8.3 Instance layout / fields / class size.** Blocked by §7.8.2. Common ixwebsocket-wrapper layouts put `ix::WebSocket _ws` at offset 0 (sizeof `ix::WebSocket` ≈ 400–600 B depending on build config, so class size likely `[sizeof(ix::WebSocket) + sizeof(std::function) * N]`), but exact size **must not be guessed**.

**7.8.4 Constructor / destructor VAs.** Blocked. A WrappedWebSocket instance likely allocated via `std::make_shared<WrappedWebSocket>(...)` or `new WrappedWebSocket(...)` from Potassium's sUNC WebSocket primitive glue (lua `websocket.connect(url)` → C-closure → `new WrappedWebSocket` → `Connect(url)` → push userdata to Luau). `_Ref_count_obj7<WrappedWebSocket>` TD would confirm `make_shared`; F77 doesn't list one, so **plain `new` / unique_ptr more likely than shared_ptr**. Search Caesar-encoded `.?FA?$_Wjk_htzsy_tgo7@ABwfuujiBjgXthpjy`.

### 7.9 Phase-C relevance — what CorvusExec clones here

| Item | Potassium emits | CorvusExec clone action |
|---|---|---|
| Bare `WrappedWebSocket` vtable TD | NONE | Emit nothing — match by construction (non-virtual class) |
| Lambda TDs (OnMessage path) | ≥6 across 3+ `.data` clusters | Will emit naturally when our code uses `std::function<void(unique_ptr<WebSocketMessage>&)>` captured in a `Connect` method; XOR-0xC4 post-link pass covers them |
| ix::WebSocket dependency | Static-linked ixwebsocket + mbedTLS | Mirror in build: vendor `ix::WebSocket` + `ix::SocketMbedTLS` statically |
| Connect signature | `bool Connect(std::string)` | Match exactly for Luau-side sUNC `websocket.connect(url) -> WebSocketObject` parity |
| OnMessage callback type | `std::function<void(const std::unique_ptr<ix::WebSocketMessage>&)>` | Match (not `shared_ptr`, not `by-value`); matches ixws `setOnMessageCallback`'s `OnMessageCallback` alias |

**Sign:** zero-vtable classes contribute zero YARA-visible RTTI surface. Every non-virtual wrapper contributes under XOR-C4 for its lambda captures and emits no plaintext class string. This is the posture property Phase-C §2 line "Plaintext IAT strings: 0" bakes in by construction.

### 7.10 Invisibility angle (MEMORY #20)

YARA rule keying on `.?AVWrappedWebSocket@@` plaintext bytes would **not fire on Potassium at all** (string doesn't exist unencrypted) — this is invisibility, not survival. Reproducing requires (a) **no virtual methods** on wrapper, (b) XOR-C4 post-link over `.rdata` + `.data` RTTI inventory for any lambda captures. Matching (a) is `/GR-` compile option or just writing non-polymorphic classes; (b) is Phase-B XOR-C4 build-pass work.

---

## 8. ixwebsocket WebSocket upgrade handshake vocabulary (F42, F43)

### 8.1 Opening handshake template (`0x180480130 — 0x1804802A0`)

WS upgrade request template used by ixwebsocket:

| VA | Decoded |
|---|---|
| `0x180480134` | `"GET "` |
| `0x180480140` | `"Unable to connect to "` (error msg) |
| `0x180480158` | `"Upgrade: websocket\r\n"` |
| `0x180480170` | `"Host"` |
| `0x180480178` | `"Sec-WebSocket-Version: 13\r\n"` (RFC 6455 pinned) |
| `0x180480198` | `"Connection: Upgrade\r\n"` |
| `0x1804801B0` | `"Failed sending GET request to "` |
| `0x1804801D0` | `"Sec-WebSocket-Key: "` |
| `0x1804801E8` | `"HTTP/1.1"` |
| `0x1804801F8` | `"Failed reading HTTP status line from "` |
| `0x180480220` | `", status: "` |
| `0x180480230` | `", HTTP Status line: "` |
| `0x180480248` | `"Expecting HTTP/1.1, got "` |
| `0x180480268` | `"Rejecting connection to "` |
| `0x180480288` | `"Expecting status 101 (Sw"` (truncated — "Switching Protocols") |
| `0x180480430` | `"https://"` |
| `0x180480440` | `"http://"` |

### 8.2 Scheme-prefix pair in URL-scheme dispatch table @ `0x180480430`

Raw first 32: `ac b0 b0 b4 b7 fe eb eb c4 c4 c4 c4 c4 c4 c4 c4 ac b0 b0 b4 fe eb eb c4`

Decoded: `https://\0\0\0\0\0\0\0\0http://\0`

Scheme-prefix pair in URL-scheme dispatch table. Not a complete URL. Followed by per-protocol handler slab at +0x18.

### 8.3 libcurl's internal Curl_handler protocol-handler table @ `0x180480440`

256-byte context: entries at stride 12 bytes = `<scheme>\0<4-byte value XOR-C4'd><terminator>`:

```
off +0:   ac b0 b0 b4 fe eb eb c4            = "http://\0"
off +8:   04 eb 8d 44 c5 c4 c4 c4             = XOR-C4: c0 2f 49 80 01 00 00 00
off +16:  a4 08 d6 44 c5 c4 c4 c4             = XOR-C4: 60 cc 12 80 01 00 00 00
off +24:  34 e3 c8 44 c5 c4 c4 c4             = XOR-C4: f0 27 0c 80 01 00 00 00
off +32:  14 42 d5 44 c5 c4 c4 c4             = XOR-C4: d0 86 11 80 01 00 00 00
```

Trailing `80 01 00 00 00 00 00 00` after each entry is stable qword (image-base-relative flags or `defport|protocol` fields). 4-byte "c0 2f 49 80 ..." sections are relocatable function pointers into `.text` (addresses `0x18(49 2f c0)` etc., obfuscated at rest; .reloc fixes them up at load).

**Classification**: libcurl's internal `Curl_handler` protocol-handler table matching `struct Curl_handler` layout in `curl/lib/urldata.h`. **Not WebSocket, not target URL** — libcurl's scheme → handler-vtable dispatch registry (HTTP, HTTPS, FTP, FTPS, DICT, FILE, TELNET, LDAP, etc.).

### 8.4 Hit decoded — libcurl internal doc URLs (F42)

| VA | Decoded |
|---|---|
| `0x1803fe41e` | `https://curl.se/docs/docs/http-cookies.html` |
| `0x180401166` | `https://curl.se/docs/alt-svc.html` |
| `0x180401303` | `https://curl.se/docs/hsts.html` |
| `0x180455bf7` | `https://github.com/dharma` + non-URL bytes (libcurl changelog or test-fixture ref `dharma/domato` fuzzer author; appears in curl test data) |

All four libcurl internals, not live endpoints.

---

## 9. Zero endpoint strings at rest (F42)

### 9.1 Pattern search over all 8 memory blocks (5,375,288 bytes total)

| Pattern (ASCII) | XOR-C4 bytes | Hits |
|---|---|---|
| `wss://` | `B3 B7 B7 FE EB EB` | **0** |
| `ws://`  | `B3 B7 FE EB EB` | **0** |
| `https://` | `AC B0 B0 B4 B7 FE EB EB` | **5** (all libcurl internals — see §8.4) |
| `http://`  | `AC B0 B0 B4 FE EB EB`    | **1** |
| `://`      | `FE EB EB`               | 15 (superset) |
| `discord` (plain) | `A0 AD B7 A7 AB B6 A0` | **0** |
| `potassi` (plain) | `B4 AB B0 A5 B7 B7` | **0** |

Evidence IDs (REA `search_bytes`):
- `wss://`: `ev_94b42b3655ffba9c7f1422bc136974f2fa6348ed9b4968e601afd96d80c29099`
- `ws://`: `ev_9de442d6a407c7479f944d3ded0e4ed18f740440b9416b4a4850bc5c116f57db`
- `https://`: `ev_b39039bd783135e2d05e39516089011cf3cc608b0b9d67269ccd20c869dcb679`
- `http://`: `ev_3f79e1f71ee531b41c9f2fa1e95c9209dea36c5e7ec7cd6a123cbb5a925bc8fd`
- `://`: `ev_c5095d1758418fb76edb976e36d2a4124f12e67b81e38007321ddb5b0b9f705b`
- `discord`: `ev_24528daf02e70c3d38673f270d2fa29913659694f27f9ba80725eef99fb45696`
- `potassi`: `ev_698f8c9e3db66726811f25b7d7fb7f9823834f3fe51a0282dec7a1c65ff7b8b3`

### 9.2 Conclusion

Potassium's WebSocket endpoints (if any) set at **runtime**, not baked into shipped DLL. Either:
- Provided via UI/config/env-var at launch
- FNV-1a hashed and reconstructed at runtime from scattered fragments
- Received over side channel (named pipe from loader.exe, launcher param)

**Phase C implication: our clone does not need baked-in endpoint set.** ixwebsocket statically linked as general-purpose library, not wired to specific server. Expose to Luau sandbox as `WebSocket.new(url)` where `url` comes from user script.

See sibling doc `tls-pinning-endpoints.md` for the launcher-side `wss://` endpoints and GTS WE1 pinning.

---

## 10. Non-URL `://` hits (9 contextual, superset)

15 `://` hits minus 6 scheme-prefix hits above = 9 contextual hits. Each inside larger error/log/doc template string (RFC URL references in mbedTLS, nlohmann JSON validation errors, libcurl CURLOPT_URL error template). None opens with `wss://` or `ws://`; all begin with `http://` or `https://`.

---

## 11. Phase C recipe for mbedTLS + IXWebSocket

1. **Link mode**: statically link IXWebSocket **v11.4.6** with mbedTLS backend only (`USE_MBED_TLS=ON`, `USE_OPEN_SSL=OFF`, `USE_SECURE_TRANSPORT=OFF`, `USE_TLS=ON`, `USE_WS=ON`).
2. **Dependency surface**: mbedTLS v3.6.2 (vcpkg port `bd2f1f8c2f`), zstd (per F25), no OpenSSL, no SecureTransport, no system winhttp from WS path.
3. **Vtable count discipline**: expose exactly these 5 polymorphic classes to RTTI (6 if adding SocketOpenSSL — don't). Adding extra polymorphic types inflates `.rdata` fingerprint.
4. **RTTI obfuscation discipline**: if keeping RTTI (Potassium does — `/GR` is ON), run post-link pass that:
   - Caesar+5 shifts class-name string body (keep `.?AV`/`.?AU` prefix and `@@` suffix untouched)
   - XOR-0xC4 encodes **all** of COL, CHD, BCD, and vtable function-pointer slots
   - Leaves TypeDescriptor header (vftable ptr + 8-byte spare) unencoded
   - Writes tiny loader-side decode pass (per F11 posture — loader already does IAT XOR-C4 pass; extend to `.rdata` RTTI-adjacent zones)
5. **Posture match for Phase C clone**: if mbedTLS backend used, vcpkg + mbedTLS 3.6.2 (matches Potassium) OR disable mbedTLS error-file capture macros (`-DMBEDTLS_ERROR_C=OFF` + custom `MBEDTLS_PRINTF_FILE` empty) to kill path leak; ship with XOR-C4 post-link pass over strings regardless. Alternative: WinHTTP for TLS to get truly stringless TLS surface. IX `"ssl/mbedtls"` is itself visible telltale once decrypted.
6. **vcpkg buildtree path leak**: the vcpkg buildtree path in every mbedTLS error string is a **fingerprint**. `v3.6.2-bd2f1f8c2f` is specific vcpkg port revision; grepping other binaries for same revision ID is reliable "same supply chain" check.
7. **No baked endpoints in `.rdata`**. Match Potassium: runtime-inject all `wss://` URLs.

---

## 12. Posture / anti-RE takeaways

1. The entire mbedTLS + IXWebSocket surface lives in `.rdata`, 100% XOR-0xC4 obfuscated at rest. YARA rule keyed on `"TLS-ECDHE-RSA-WITH-AES"` or `"mbedtls_ssl_"` finds **zero** hits — those are `TLS-ECDHE-RSA-WITH-AES` ⊕ 0xC4.
2. `.rdata` holds not just strings but **pointer + jump tables for mbedTLS internal dispatch** (seen in IXWebSocket connection-state table @ `0x18047FE90+0x7C` — qword VAs that at rest look like `44 C5 C4 C4 C4` — all XOR-C4'd). Decrypt at runtime (likely by loader or SSE XOR routine like F13's `0x180365890`).
3. The vcpkg buildtree path in every mbedTLS error string is a fingerprint.
4. CORS/connection-filter API versioning: ixws builds with `USE_MBED_TLS=ON`, matches canonical vcpkg port setting.

---

## 13. Followups queued

- **F156b** (if spawned): Offline XOR-0xC4 decrypt `.rdata` → find `_Func_impl_no_alloc<lambda>::vftable` pointer stored by `WrappedWebSocket::Connect` body → `procedure_pseudo_code` on that body → derive instance layout + class size + ctor/dtor VAs. Target: `Decisions/2026-11-29-wrappedws-phase-c-shape.md`.
- F156 was PARTIAL — see §7.8 for unresolved fields.
- F157 (CExplorer deep walk — different story since CExplorer has actual vtable, F154 line 1831 `_Ref_count_resource<Instance, lambda_30>::Render@CExplorer`).
- libcurl-ixwebsocket interplay: both link mbedtls strings. If libcurl uses schannel and ixws uses mbedtls, 20+ mbedtls error hits may indicate ixws also uses libcurl for HTTP handshake upgrade.

---

## 14. Evidence provenance

All byte citations derived from SHA256 `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233`.

Source map:

| Section | Source F-file |
|---|---|
| §1 version banners | F40 + F240 + F161 |
| §2 cipher inventory | F40 + F240 |
| §3 curves/sigs/hash/PSA | F40 |
| §4 FUN_1803b3260 falsification | F27 |
| §5 5 polymorphic `ix::*` classes | F161 + F129 |
| §6 `ix::*` namespace non-vtable refs | F161 |
| §7 WrappedWebSocket | F156 |
| §8 ixws upgrade handshake | F42 + F43 |
| §9 zero endpoints at rest | F42 |
| §10 `://` contextual hits | F42 |
| §11 Phase C recipe | aggregated |

Cross-references preserved in `_sources/` subdir F-files.
