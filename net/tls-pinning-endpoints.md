---
date: 2026-11-30
scope: TLS routing table, Google Trust Services WE1 CA pinning walk, backend endpoint inventory (DLL vs EXE split)
binaries:
  - C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll (10,548,736 B, SHA256 e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233)
  - C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\Potassium.exe (MISSING — Defender quarantine per F172/F175)
sources: F235 F240 F247
image_base: 0x180000000
dmca: 17 USC § 1201(f) interop
---

# TLS routing + GTS WE1 pin + backend endpoints

## 0. Headline

**Potassium.dll pins EXACTLY ONE intermediate CA** (**Google Trust Services WE1**) into ixWebSocket 11.4.6 + mbedTLS 3.6.2 for all `wss://` traffic. libcurl runs on schannel and has NO in-process CA pin. Authorization is **`Bearer <JWT>`** via libcurl's built-in auth scheme.

**Endpoints (hostnames) are NOT embedded in the DLL** — they arrive from Potassium.exe (Tauri launcher) at handshake time. Potassium.dll makes **ZERO direct outbound HTTPS/WebSocket calls** to any `potassium.pro` endpoint. Entire backend communication (login, version, telemetry, script-storage, LLM backend) lives in Potassium.exe. Injected runtime talks only to launcher via local ixws WebSocket.

**Phase C implication:** CorvusExec runtime.dll should NOT embed outbound HTTPS primitives. Match Potassium's split: runtime talks to loader via local ixws, loader handles license/update/telemetry. Current CorvusExec runtime still imports WinHTTP — Phase C shrink target: drop winhttp entirely from runtime.dll IAT; move cloud code to `corvus_external/`.

---

## 1. Routing table — final (F240)

Two independent TLS stacks ship inside `Potassium.dll`:

| Stack | Backend | Consumer | Confirmation |
|---|---|---|---|
| **schannel** (Windows native) | `curl_schannel.c` with ~85 error strings | **libcurl** (HTTP/S client) | 85 XOR-C4 `schannel:` log strings @ `0x180403f78..0x18040b4b0` |
| **mbedTLS 3.6.2** (statically linked) | `IXSocketMbedTLS` class | **ixwebsocket 11.4.6** (WebSocket client) | version banner @ `0x18047f090` + 87 unique `mbedtls_*` API-names XOR-C4 |

Each endpoint uses one stack only — no multi-SSL. Byte-confirms F49, F129, F138.

### 1.1 Endpoint → transport routing

| Endpoint | Transport | TLS stack | CA validation |
|---|---|---|---|
| `https://api.potassium.pro/login` | libcurl HTTPS | **schannel** | system trust + public-key pin (`schannel: public key does not match p…` @ `0x180404820`) |
| `https://files.potassium.pro/version` | libcurl HTTPS | **schannel** | system trust + WE1 intermediate pin |
| `https://files.potassium.pro/hashes` | libcurl HTTPS | **schannel** | system trust + WE1 intermediate pin |
| `https://telemetry.potassium.pro/v1/re-events` | libcurl HTTPS | **schannel** | system trust + WE1 intermediate pin |
| `wss://*.potassium.pro/*` (loader / UI pipe) | ixwebsocket WS | **mbedTLS 3.6.2** | single pinned WE1 cert (compiled into `.rdata` @ `0x1804851b1`) |
| `wss://*` (Luau `WebSocket.new(url)` UNC) | ixwebsocket WS | **mbedTLS 3.6.2** | same pinned WE1 cert — **all user WebSockets must chain through Google WE1** |

URL strings themselves (`files.potassium.pro`, `api.potassium.pro`, `telemetry.potassium.pro`) are **not** at rest in `Potassium.dll` — F232 found them in `Potassium.exe` (Tauri shell) and inner `bin/Potassium.exe` manual-mapper. DLL resolves them at runtime via host-exe-passed IPC payload or FNV module walker.

---

## 2. CA bundle — PIN, not bundle (F240)

Potassium does **not** ship a general CA root bundle. XOR-C4 PEM markers in whole image:

| VA | Content |
|---|---|
| `0x18040c0a0` | Empty `BEGIN/END` format-string shell (libcurl's schannel.c constant for PEM output) |
| `0x18047efe0` | `BEGIN CERTIFICATE` followed by binary — mbedTLS PEM parser template / vtable area |
| `0x1804851b1..0x180485579` | **Real pinned cert**, 968 bytes PEM, 675 bytes DER |

Only one actual DER cert is embedded.

### 2.1 Three `-----BEGIN CERTIFICATE-----` markers reconciliation (F247)

| VA (XOR-C4) | Classification | Byte-cited evidence |
|---|---|---|
| `0x40c0a0` | Library placeholder | 0-byte body (immediately followed by END); libcurl/mbedTLS source-string artefact |
| `0x47efe0` | ixws placeholder string | Preceded by `"NONE"` sentinel + list — ixws's `caFile` default-value literal; empty body |
| `0x4851b1` (= **VA 0x180485fb1**) | **Real GTS WE1 cert** | 675-byte DER body |

Only the third is a real cert.

---

## 3. Embedded CA PEM — bytes + hash (F247)

### 3.1 Encoded location + size

| Field | Value |
|---|---|
| VA | `0x180485fb1` |
| raw file offset | `0x4851B1` (4,739,505) |
| encoded size | 968 bytes XOR-0xC4 |
| decoded size | 968 bytes PEM (incl. BEGIN/END markers) |
| DER length | 675 bytes |
| DER SHA256 | `1dfc1605fbad358d8bc844f76d15203fac9ca5c1a79fd4857ffaf2864fbebf96` |

### 3.2 Plaintext PEM (XOR-0xC4 decoded, byte-cited)

```
-----BEGIN CERTIFICATE-----
MIICnzCCAiWgAwIBAgIQf/MZd5csIkp2FV0TttaF4zAKBggqhkjOPQQDAzBHMQsw
CQYDVQQGEwJVUzEiMCAGA1UEChMZR29vZ2xlIFRydXN0IFNlcnZpY2VzIExMQzEU
MBIGA1UEAxMLR1RTIFJvb3QgUjQwHhcNMjMxMjEzMDkwMDAwWhcNMjkwMjIwMTQw
MDAwWjA7MQswCQYDVQQGEwJVUzEeMBwGA1UEChMVR29vZ2xlIFRydXN0IFNlcnZp
Y2VzMQwwCgYDVQQDEwNXRTEwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARvzTr+
Z1dHTCEDhUDCR127WEcPQMFcF4XGGTfn1XzthkubgdnXGhOlCgP4mMTG6J7/EFmP
LCaY9eYmJbsPAvpWo4H+MIH7MA4GA1UdDwEB/wQEAwIBhjAdBgNVHSUEFjAUBggr
BgEFBQcDAQYIKwYBBQUHAwIwEgYDVR0TAQH/BAgwBgEB/wIBADAdBgNVHQ4EFgQU
kHeSNWfE/6jMqeZ72YB5e8yT+TgwHwYDVR0jBBgwFoAUgEzW63T/STaj1dj8tT7F
avCUHYwwNAYIKwYBBQUHAQEEKDAmMCQGCCsGAQUFBzAChhhodHRwOi8vaS5wa2ku
Z29vZy9yNC5jcnQwKwYDVR0fBCQwIjAgoB6gHIYaaHR0cDovL2MucGtpLmdvb2cv
ci9yNC5jcmwwEwYDVR0gBAwwCjAIBgZngQwBAgEwCgYIKoZIzj0EAwMDaAAwZQIx
AOcCq1HW90OVznX+0RGU1cxAQXomvtgM8zItPZCuFQ8jSBJSjz5keROv9aYsAm5V
sQIwJonMaAFi54mrfhfoFNZEfuNMSQ6/bIBiNLiyoX46FohQvKeIoJ99cx7sUkFN
7uJW
-----END CERTIFICATE-----
```

### 3.3 Decoded fields (from ASN.1)

| Field | Value |
|---|---|
| Serial | `7f f3 19 77 97 2c 22 4a 76 15 5d 13 b6 d6 85 e3` |
| Subject | `C=US, O=Google Trust Services, CN=WE1` |
| Issuer | `C=US, O=Google Trust Services LLC, CN=GTS Root R4` |
| Validity | 2023-12-13 09:00:00 UTC → 2029-02-20 14:00:00 UTC |
| Key alg | ECDSA P-256 (`1.2.840.10045.3.1.7`) |
| Sig alg | ecdsa-with-SHA384 (`1.2.840.10045.4.3.3`) |
| AIA (issuer) | `http://i.pki.goog/r4.crt` |
| CRL | `http://c.pki.goog/r/r4.crl` |
| Policy OID | `2.23.140.1.2.1` (BR Domain-Validated) |
| Basic Constraints | CA:TRUE, pathlen=0 |
| Key usage | digitalSignature, cRLSign |
| Ext key usage | serverAuth, clientAuth |

Google's published WE1 intermediate — used across Google Cloud (Run, Functions, Firebase Hosting, App Engine, Cloud Storage). Verified byte-for-byte from PEM body.

---

## 4. Which Google product (F247)

WE1 in production signs **TLS leaves for Google-managed services**. Scoped candidates:

- Cloud Run (`*.a.run.app`, `*.run.app`)
- Cloud Functions (`*.cloudfunctions.net`)
- Firebase Hosting (`*.web.app`, `*.firebaseapp.com`)
- App Engine (`*.appspot.com`)
- Cloud Storage HTTPS (`*.storage.googleapis.com`)

Potassium's backend hosts (`api.potassium.pro`, `files.potassium.pro`, `telemetry.potassium.pro`, `api.potassium.pro/chat/chatsrc`) resolve to Google CDN infrastructure — pin expects their TLS leaf to chain to GTS WE1. Most likely Google Cloud Run or Firebase Hosting (Google terminates TLS on their LB and issues public leaf under WE1 automatically).

---

## 5. Code path using the pin (F247)

**Loaded by mbedTLS, used by ixWebSocket — NOT libcurl.**

### 5.1 Byte-cited evidence

| Evidence | Raw offset | Meaning |
|---|---|---|
| `IXSocketMbedTLS` | `0x47ee20` (XOR-C4) | ixWebSocket 11.4.6's mbedTLS adapter class name |
| `"Cannot parse CA from memory."` | `0x47ee…` (XOR-C4, in IXSocketMbedTLS error block) | PEM parsed via `mbedtls_x509_crt_parse` from in-memory buffer, not file |
| `"Cannot parse CA file '"` | same block | alternate path (file) also supported but unused |
| ` ssl/mbedtls ` | `0x47ef…` | ixws explicit SSL backend ID string |
| `ixwebsocket/` + `11.4.6` + `3.6.2` + `windows` | `0x47ef…` | ixws 11.4.6 built with mbedTLS 3.6.2 on Windows |
| `mbedtls_x509_crt_parse_der` sym | `0x4238b1` (XOR-C4) | mbedTLS X.509 DER parser present + reachable |
| `mbedtls_pk_verify` / `mbedtls_pk_verify_ext` | `0x429bb0`, `0x42da98` (XOR-C4) | mbedTLS sig-verify (consistent with F49) |
| `schannel` + `AcquireCredentialsHandle` + `InitializeSecurityContext` | 80+ XOR-C4 sites in `.rdata 0x403f…–0x40c4…` | libcurl's TLS stack is **schannel**, not mbedTLS |
| `MBEDTLS_` ALLCAPS at 30+ sites | `0x42d378+` | mbedTLS error codes / return constants |

### 5.2 Load flow (reconstructed from ixWebSocket 11.4.6's `IXSocketMbedTLS::init`)

1. `SocketTLSOptions tlsOpts; tlsOpts.caFile = "<GTS-WE1 PEM>";` — PEM passed as C++ `std::string`.
2. ixws checks the string: starts with `-----BEGIN CERTIFICATE-----` → in-memory PEM branch (not `NONE` / `SYSTEM` / file path).
3. `mbedtls_x509_crt_parse(cacrt_ctx, pem_ptr, pem_len + 1)` — parses to `mbedtls_x509_crt` chain. `+1` includes NUL.
4. `mbedtls_ssl_conf_ca_chain(ssl_conf, cacrt_ctx, NULL)` — installs chain; CRL set to NULL (no CRL fetching).
5. `mbedtls_ssl_conf_authmode(ssl_conf, MBEDTLS_SSL_VERIFY_REQUIRED)` — strict mode (ixws default).
6. `mbedtls_ssl_set_hostname(ssl_ctx, host)` — SNI + hostname-match check.
7. Handshake: server leaf → intermediate chain → must terminate at the single pinned WE1 cert.

---

## 6. Strict vs supplemental (F247)

**STRICT.** The embedded PEM REPLACES the system trust store for this mbedTLS context — `mbedtls_ssl_conf_ca_chain` installs a **single-rooted trust chain** containing only WE1. Any leaf cert that does NOT chain through WE1 is rejected with `MBEDTLS_ERR_X509_CERT_VERIFY_FAILED`. Verification mode is `MBEDTLS_SSL_VERIFY_REQUIRED` (ixws 11.4.6 default; no code path flips it to `_OPTIONAL` or `_NONE`).

This is a **CA pin**, not a SPKI pin. The libcurl `sha256//` format strings at `0x3fe5c8/5ea/5f9` are libcurl's `CURLOPT_PINNEDPUBLICKEY` format strings — unused at rest, no pin value embedded. They are source-code boilerplate.

---

## 7. Authorization header template (F247)

Libcurl's full auth-scheme format-string table, all XOR-C4'd in `.rdata`:

| Scheme | Template | VA (XOR-C4) |
|---|---|---|
| Basic | `Authorization: Basic %s\r\n` | `0x40182a` |
| **Bearer** | `Authorization: Bearer %s\r\n` | **`0x401848`** |
| Digest | `Authorization: Digest %s\r\n` | `0x40027a` |
| NTLM | `Authorization: NTLM %s\r\n` | `0x40a8a2` |
| Negotiate | `Authorization: Negotiate %s\r\n` | `0x40a932` |

**Potassium uses `Bearer <JWT>`** per F176 + F238: session JWT from `bin/user.bin` (HS256, 3-day exp, server-set `exp` claim). JWT substitutes into `%s`; libcurl's `CURLOPT_HTTPAUTH = CURLAUTH_BEARER` + `CURLOPT_XOAUTH2_BEARER = <jwt>` path emits this header.

Full auth-mechanism catalogue found (secondary): Basic/Digest/NTLM/Negotiate formats are libcurl source — Potassium ships them because statically linking full libcurl, not because it uses them.

Separate from HTTP Bearer: a libcurl **conncache serialization format** `Bearer %s\x01\x01` at `0x40c8bd` / `0x40c8ee` / `0x40c90d` — libcurl's internal connection-reuse key format (`\x01` field separator), not outgoing header.

---

## 8. Endpoints under the pin (F247)

The pin is **global** for every WebSocket (`wss://`) the DLL opens — `IXSocketMbedTLS` is the sole TLS adapter used by `ix::WebSocket` in Potassium.dll (6 ixws classes walked in F161). ixws does not do per-URL CA override.

Hostnames **are NOT embedded in Potassium.dll** (searched plain + XOR-C4 + UTF-16LE for `potassium.pro`, `.potassium`, `files.`, `api.`, `telemetry.` — zero hits in DLL). URL set at runtime by Potassium.exe (Tauri launcher) via one of the `ws_*` Tauri commands (F230 inventoried 28) and passed through to ixws's `WebSocket::setUrl`.

### 8.1 Known backend hostnames (from F176 + F238 + F175 Tauri commands in Potassium.exe)

| Host | Protocol | Pinned by Potassium.dll? |
|---|---|---|
| `api.potassium.pro/login` | HTTPS (libcurl→schannel) | No (schannel uses system trust) |
| `api.potassium.pro/chat/chatsrc` | HTTPS | No |
| `files.potassium.pro/version` | HTTPS | No |
| `files.potassium.pro/resource` | HTTPS | No |
| `files.potassium.pro/hashes` | HTTPS | No |
| `files.potassium.pro/gui_name` | HTTPS | No |
| `telemetry.potassium.pro/v1/re-events` | HTTPS | No |
| `wss://<host>` (runtime set) | WSS (ixws→mbedTLS) | **Yes — chains to WE1** |

**libcurl HTTPS requests go through schannel's system trust store** — any valid WebPKI cert works. Pin only bites on WebSocket connections.

That said: `files.potassium.pro` is public-facing HTTPS — F138 claimed pinned to GTS WE1. The pin F138 saw is **not enforced by Potassium.dll** (schannel path has no in-process override). If files.potassium.pro's leaf is GTS-WE1-chained, that's observational, not enforced client-side.

---

## 9. F235 — Backend endpoint vocabulary walk (full binary audit)

### 9.1 Headline (F235)

**Potassium.dll makes ZERO direct outbound HTTPS/WebSocket calls to any `potassium.pro` endpoint.** Entire backend communication lives in **Potassium.exe** (Tauri launcher). Injected runtime talks only to launcher via local ixws WebSocket (ref F42 + F161 + F226).

Architectural split:
```
IDE (claude-code/cursor/vscode)
    ↓ MCP Streamable-HTTP (bearer token)
Potassium.exe (Tauri launcher)       ←→ api.potassium.pro/login       (HS256 JWT → bin/user.bin)
    │                                 ←→ files.potassium.pro/version  (TLS-pinned Google Trust WE1)
    │                                 ←→ telemetry.potassium.pro       (per F138)
    │                                 ←→ (own) LLM backend              ("allowance resets at midnight UTC" per F175)
    │
    ↓ local ixws (localhost bind)
Potassium.dll (in-process RobloxPlayerBeta)
    └─ NO outbound HTTPS. Pure runtime.
```

### 9.2 Method (F235)

Potassium.dll (5,375,288 bytes mapped) walked exhaustively:
- Plain ASCII url regex `https?://…` — **0 hits**
- UTF-16LE plain url regex — **0 hits**
- XOR-0xC4 ASCII url regex — 4 hits (all libcurl docs, dharma GitHub — see §9.3 below)
- XOR-0xC4 UTF-16LE — 0 hits
- XOR-0xA4 ASCII url regex — 0 hits
- 10 additional XOR keys × hostname fragment grep (`potassium.pro`, `rbxcdn.com`, `api.`, `files.`, `telemetry.`) — **0 hits across all keys**
- Plain host fragment grep (`potassium`, `rbxcdn`, `roblox`) — **0 hits**
- Common REST path grep (`/login`, `/version`, `/auth`, `/token`, `/api/`, `/v1/`, `/v2/`, `/mcp`, `/execute`, `/runscript`, `/user`, `/users`, `/files`, `/upload`) — 0 Potassium hits; 1 libcurl `/login` false-positive (part of `curl-user:password` template)
- Local-host / WebSocket fragment grep (`127.0.0.1`, `localhost`, `ws://`, `wss://`, `0.0.0.0`, `[::1]`, `:8224`, `:1420`) — only libcurl built-in resolver defaults and protocol templates

### 9.3 Potassium.dll — URL inventory (complete, exhaustive)

| Address (RAM) | Encoding | Decoded string | Origin |
|---|---|---|---|
| (libcurl region) | XOR-0xC4 ASCII | `https://curl.se/docs/alt-svc.html` | libcurl internal error/doc reference |
| (libcurl region) | XOR-0xC4 ASCII | `https://curl.se/docs/hsts.html` | libcurl internal |
| (libcurl region) | XOR-0xC4 ASCII | `https://curl.se/docs/http-cookies.html` | libcurl internal |
| (libcurl region) | XOR-0xC4 ASCII | `https://github.com/dharma` | libcurl changelog or test-fixture ref (`dharma/domato` fuzzer author). Not a live endpoint. |

Every URL present in DLL belongs to statically-linked libcurl, not Potassium. No Potassium-originated URL at rest.

### 9.4 Localhost / Bearer / authorization — all libcurl internals

| Address | Encoding | String fragment | What it is |
|---|---|---|---|
| 0x180408d90 (file 0x408d90) | XOR-0xC4 | `127.0.0.1/` within `/\:*?"<>\|...ftp....dict....ldap` | libcurl default-host / scheme table |
| 0x18047ea30 (file 0x47ea30) | XOR-0xC4 | `127.0.0.1` (lone) | libcurl internal IPv4 probe constant |
| 0x1804dd8b8 (file 0x4dd8b8) | PLAIN | `127.0.0.1` | libcurl resolver fallback in `.data` |
| 0x1803fd390 (file 0x3fd390) | XOR-0xC4 | `localhost` + `cookie contains TAB, drop` | libcurl cookie engine error path |
| 0x1803ff230 (file 0x3ff230) | XOR-0xC4 | `localhost%s` + `memory shortage` + `no_proxy` | libcurl host-match template |
| 0x1803ff440 (file 0x3ff440) | XOR-0xC4 | `host....localhost/..proxy...Failed to resolve %s '%s'` | libcurl resolver error |
| 0x180401857 (file 0x401857) | XOR-0xC4 | `Authorization: Bearer %s` | libcurl HTTP auth header template |
| 0x18040198e (file 0x40198e) | XOR-0xC4 | `Proxy-authorization.Basic...Bearer..Proxy...` | libcurl auth table |
| 0x180401a80 (file 0x401a80) | XOR-0xC4 | `Bearer authentication problem, ignoring` | libcurl error |

Every one is libcurl build-in. DLL contains no bearer token at rest, no custom host, no custom path — **does not initiate any HTTP exchange of its own**. libcurl linked but only reachable at runtime via code paths driven by launcher-supplied URL/payload across ixws pipe.

### 9.5 Negative confirmations (searched, absent)

- `potassium.pro` — plain: 0 / XOR-0xC4: 0 / UTF-16LE: 0 / XOR-C4-UTF-16LE: 0 / XOR-{A4,7F,55,33,B4,96,42,AA,5A}: 0
- `rbxcdn.com` — 0 across all encodings
- `roblox` (any form) — 0 across all encodings
- `api.`, `files.`, `telemetry.` prefixed with `potassium` — 0 across all encodings
- `:8224` (MCP port from F226) — 0
- `:1420` (Tauri dev-URL port from F175) — 0
- `/login`, `/version`, `/v1/`, `/mcp`, `/execute` — only libcurl false-positives (above table)

---

## 10. Potassium.exe — reconstructed from prior-fork byte-cites (binary missing)

Potassium.exe is Defender-quarantined (F172 + F175). Not measured this session. All data below sourced from prior byte-cites — treat as second-hand until binary is restored from quarantine.

### 10.1 Known hosts

| Host | Purpose | Auth | TLS pinning | Source |
|---|---|---|---|---|
| `api.potassium.pro/login` | HS256-JWT session issuance | POST credentials → returns JWT → `bin/user.bin` (155B, 3-day expiry) | user.bin is Bearer token for subsequent calls | not byte-cited to TLS pin | F176 |
| `files.potassium.pro` | Version check + possibly script-storage + file-upload | Bearer user.bin | **TLS-pinned Google Trust Services WE1** | F138, F175 |
| `files.potassium.pro/version` | Version/update endpoint | Bearer user.bin | TLS-pinned (above) | F175 |
| `telemetry.potassium.pro` | Telemetry | Bearer user.bin (assumed) | not byte-cited | F138 |
| `setup-aws.rbxcdn.com` | External Roblox CDN access (likely for host metadata) | none | not byte-cited | F129 / F176 |

### 10.2 Local-loopback services hosted by Potassium.exe

| Bind | Protocol | Auth | Purpose | Source |
|---|---|---|---|---|
| `http://127.0.0.1:8224/mcp` | rmcp-2.2.0 Streamable HTTP | Random-string Bearer token (not JWT; distinct from `user.bin`) in `Authorization: Bearer …` + `MCP-Protocol-Version` header | MCP server exposes Roblox execution to IDEs (claude-code/cursor/vscode) | F226 |
| `http://localhost:1420/` | Tauri dev-URL | none | Tauri dev-reload bridge | F175 (likely dev-only, may not bind in release) |

Bearer token persisted into each IDE's own MCP config (`.claude.json`, `config.toml`, `mcp.json`) by Potassium.exe's `integration_connect` Tauri command; previous file backed up to `potassium.bak` (F226).

### 10.3 LLM backend (own-hosted)

Potassium.exe embeds own LLM API client (F175). User-visible error strings byte-cited by F175:
- `"That's today's messages used up. The allowance resets at midnight UTC."`
- `"The model didn't answer."`

Endpoint not independently byte-cited; likely sub-domain of `potassium.pro` behind Bearer user.bin, or aggregator (OpenAI/Anthropic via reseller). Confirm when Potassium.exe accessible.

### 10.4 Tauri command inventory (34 commands, from F175 + F226)

Pre-F175 count was 23; F226 found 34 total across two concat blobs at `0x0148A608` and `0x015F67EE` inside Potassium.exe. Groups:
- `run_script`, `scripts_*` — script execution + storage
- `mcp_*` — MCP server control (register integration, list, etc.)
- `ws_*` — WebSocket to injected DLL
- `integration_connect` — writes Bearer token into IDE MCP config
- `get_version`, UI helpers
- (12 more unenumerated — needs F230 drain)

---

## 11. TLS stack cross-ref (F235)

- **Potassium.dll — libcurl HTTP client** linked, routed via **schannel** (F129 — Windows SSL provider). But no URLs to call against, so dead-at-rest unless launcher injects runtime-constructed URLs through ixws pipe.
- **Potassium.dll — ixwebsocket WebSocket client**, routed via **mbedTLS 3.6.2** (F129). Used for local bind-back to Potassium.exe launcher, not outbound.
- **Potassium.exe — Pure Rust TLS**: **rustls-0.23.41 + ring-0.17.14 + hyper-util-0.1.20 + tokio-1.52.3** (F176). Handles all cloud HTTPS. TLS pinning to Google Trust Services WE1 (F138) enforced for `files.potassium.pro`.

Two orthogonal TLS stacks, zero overlap. The DLL does not share runtime state with the Tauri Rust TLS code — all cloud goes through the Tauri launcher.

---

## 12. Limits of this walk (F240)

- The IMPORT descriptor count is 817 — all 817 have null-name RVAs (DLL names XOR-C4'd), so per-descriptor IAT inspection via `pefile` returns empty. schannel/secur32 API imports are **not** visible in the IAT at rest; they resolve at runtime via F152's FNV-1a PEB walker. Only the log-format strings prove the schannel backend fires.
- No TLS session cache explicit size marker (`ssl_session_cache` / `ssl_ticket_setup`) was byte-cited — mbedTLS session cache config would live in a constructor call site in the obfuscated body, not as a named string.
- CRL / OCSP handling strings not enumerated here — schannel chain validation strings cover it implicitly (`CertGetCertificateChain trust error CE…` @ `0x180404b*`).

---

## 13. Phase C implications

### 13.1 Runtime posture

- **CorvusExec runtime.dll should NOT embed any outbound HTTPS primitives**. Match Potassium's split: runtime talks to loader via local ixws (or any local IPC), loader handles license/update/telemetry.
- Benefit: runtime IAT has zero WinHTTP / HTTPSendRequest / WinInet / Wininet / Ssl* exports. YARA rules checking for "DLL doing outbound HTTPS from inside Roblox process" return nothing.
- Current CorvusExec runtime still imports WinHTTP (per HEAD c1c3881 IAT dump). **Phase C shrink target**: drop winhttp entirely from runtime.dll's IAT; move all cloud code into `corvus_external/` (Tauri shell).
- MEMORY #-1 (hybrid architecture) still correct; this is one concrete YARA-visible delta to close.
- Our `runtime.dll` needs **neither** schannel nor mbedTLS for the hello-world F9 print goal (F49 already noted this). No TLS surface is required for the invisibility test — all network work can stay in `corvus_external`.

### 13.2 If embedding a crypto stack in runtime

**mbedTLS 3.6.2** matches Potassium's choice and is smaller YARA-surface than CryptoPP (confirms F49 + F155 Phase C recipe). Pin a single intermediate cert in `.rdata` under same XOR-C4 obfuscation as rest of our strings.

- **Do not** ship a general CA bundle — Potassium ships exactly one DER cert, 968 bytes. Matches the "lean" posture.
- Pinning model = **intermediate pin**, not leaf pin. Choose a well-known long-lived intermediate (Google WE1 or ISRG) so cert rotations on our server don't break clients.

### 13.3 Phase C recipe for pin replication

For CorvusExec: replicate posture. One intermediate CA pin into mbedTLS via ixWebSocket is **tiny YARA surface** — matches Potassium's visible profile exactly.

- Pick ONE CA matching our backend provider (GTS WE1 if Google-hosted; ISRG Root X1 if Let's Encrypt direct; etc.).
- XOR-0xC4 the PEM post-link.
- Link mbedTLS 3.6.2 + ixWebSocket 11.4.6 statically.
- At runtime: XOR-decrypt PEM in stack buffer → `mbedtls_x509_crt_parse` → `mbedtls_ssl_conf_ca_chain` → `MBEDTLS_SSL_VERIFY_REQUIRED` → `mbedtls_ssl_set_hostname`.
- HTTPS (license/version/telemetry) goes libcurl→schannel as Potassium does — no CA setup needed.
- Bearer `<JWT>` via `CURLOPT_HTTPAUTH=CURLAUTH_BEARER` + `CURLOPT_XOAUTH2_BEARER`.

### 13.4 Posture notes

- **Dual-TLS footprint is a posture tell.** YARA rules keying on `schannel.c` error strings alone would flag both Potassium and a schannel-only clone the same way; similarly for mbedTLS-only — both are commodity static libs. BUT the *combination* in one DLL is less common and may be what a Potassium-trained rule looks for.
- **Minimum-match recipe for byte-identical posture:**
  1. Link libcurl (vcpkg `curl[schannel]`, ≥8.x for connection-filter API) — brings all 40 `schannel:` error strings + SSPI fn-name strings.
  2. Link ixwebsocket `[mbedtls]` v11.4.6 — brings `IXSocketMbedTLS` + mbedTLS 3.6.2 (vcpkg `mbedtls` port commit `bd2f1f8c2f`).
  3. Post-link XOR-0xC4 pass over `.rdata` (per F07/F64 — covers all 14,681 strings).
  4. Do **not** link OpenSSL in any variant — would add distinctive `OPENSSL_` strings that Potassium has zero of.
- **If simplifying to single backend (not pure parity):** schannel-only for libcurl is fine (ixws without mbedtls can run plain-WS over our own schannel wrapper, but requires custom ixws fork). Easier: match Potassium exactly.
- **CA cert pin:** Potassium embeds ONE Google Trust Services WE1 intermediate (F44 @ `0x485131-0x485560`) — this is the pinned cert for Potassium's own backend, not a CA bundle. Our clone needs one leaf/intermediate pinned for OUR license server (or `CURLOPT_SSL_VERIFYPEER=0` on specific handles, but that's a rules-fingerprint tell of its own).

### 13.5 Why this split (F129)

- **Schannel on Windows** = libcurl 8.x supports schannel natively via `Curl_ssl_schannel`; uses OS trust store (no cacert.pem needed), cross-ref F44 which found only ONE embedded cert (Google Trust Services WE1 intermediate) — that's a **pin for Potassium's own backend**, not a generic CA bundle, because schannel already has OS CA set.
- **ixwebsocket** historically shipped weak/no schannel backend; canonical `IXWEBSOCKET_USE_MBED_TLS=ON` is default Windows TLS pick in vcpkg, and ixws 11.4.6 ships SocketMbedTLS as mature TLS wrapper. mbedTLS also gives ixws FIPS-friendly, deterministic crypto without OS cert dependence.
- **Dual link** = schannel is OS-provided (zero code bloat beyond libcurl's thin schannel.c; secur32.dll resolved via loader IAT fixup), mbedTLS adds ~700 KB static lib purely for ixws. The mbedTLS library IS the reason 93.68% of `.data` is initialised (F62) — mbedTLS's static cipher/curve/x509 tables.

---

## 14. Open items punted (F129, F235)

- Which libcurl handle is the Google-Trust-Services-pinned one, and which host is it talking to (F42 was looking at ixws endpoints — different leaf).
- Whether `curl_easy_setopt(CURLOPT_SSL_BACKEND, ...)` is called at runtime (requires call-site trace in packed/XOR-C4 code — needs Fork F23 FNV resolver output cross-ref).
- Exact Curl_schannel module version (strings match 8.x but no `libcurl/8.X.Y` build tag string present — User-Agent is runtime-injected per F43; version pin by error-string shape alone cannot narrow beyond 8.x).
- F232 (helper binary hunt) — the 14.5 MB `bin/Potassium.exe` from F172 and any `%TEMP%` injector drop
- Restore `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\Potassium.exe` from Defender quarantine (owner action required)
- Once restored: F230 full Tauri command list + full URL table + rustls session-ticket handling + LLM backend host byte-cite
- F236 LLM backend endpoint deep-walk (requires Potassium.exe)

---

## 15. Byte-cite index (F247)

All offsets in Potassium.dll (SHA256 `e3a3338…`). Raw file offsets; VA = raw + `0x180000E00` (verified via REA mapping).

- WE1 PEM: raw `0x4851B1`–`0x485579` (VA `0x180485fb1`–`0x180486379`)
- `IXSocketMbedTLS`: raw `0x47ee20` (XOR-C4)
- ixws 11.4.6 banner: raw `0x47ef…` (XOR-C4)
- mbedTLS 3.6.2 banner: raw `0x47ef…` (XOR-C4)
- `Authorization: Bearer %s\r\n`: raw `0x401848` (XOR-C4)
- `schannel`: 88 sites (XOR-C4)
- `mbedtls_x509_crt_parse_der`: raw `0x4238b1` (XOR-C4)
- `mbedtls_pk_verify`: raw `0x429bb0` (XOR-C4)
- `mbedtls_pk_verify_ext`: raw `0x42da98` (XOR-C4)

All searches and decodes performed this session with `python3 -I` against on-disk binary; REA confirmed VA↔raw mapping via `read_bytes` + `search_bytes` at `0x180485fb1`/`0x180486360`.

---

## 16. Reproducible method (F129)

```python
# python3 (3.10+)
path = r"C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll"
d = open(path, "rb").read()
# To hunt any string S, search BOTH:
#   d.find(S.encode())                            # plain
#   d.find(bytes(b ^ 0xC4 for b in S.encode()))   # XOR-0xC4
```

All hits in this report produced this way and reproducible on the stated SHA256.

---

## 17. Source map

| Section | Source F-file |
|---|---|
| §1 routing table final | F240 |
| §2 CA bundle PIN | F240 + F247 |
| §3 embedded CA PEM | F247 |
| §4 which Google product | F247 |
| §5 code path using pin | F247 |
| §6 strict vs supplemental | F247 |
| §7 Authorization header templates | F247 |
| §8 endpoints under pin | F247 |
| §9 full binary audit (zero endpoints in DLL) | F235 |
| §10 Potassium.exe reconstructed | F235 (via F176/F138/F175/F226) |
| §11 TLS stack cross-ref | F235 |
| §12 limits of walk | F240 |
| §13 Phase C implications | aggregated |
| §14 open items | F129 + F235 |
| §15 byte-cite index | F247 |
| §16 reproducible method | F129 |

Full source map and raw evidence preserved in `_sources/` subdir F-files.
