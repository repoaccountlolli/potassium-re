---
date: 2026-11-30
scope: libcurl static-link full surface — version, feature set, schannel TLS backend, HTTP/FTP/SOCKS/HAProxy vocabulary, DNS, proxy env-var policy, SMTP-coincidence falsification, HttpGet (sUNC) lambda layout, iphlpapi negative
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll (10,548,736 B, SHA256 e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233)
sources: F41 F43 F45 F129 F130 F153 F159 F251 F263
image_base: 0x180000000
rdata: va=0x3eb000 vsz=0xf2748 — XOR-0xC4 obfuscated at rest (24.6% null bytes → 0xC4 ciphertext bytes)
dmca: 17 USC § 1201(f) interop
---

# libcurl + schannel stack — full surface walk

## 0. Headline

**Potassium.dll statically links libcurl 8.13.0-DEV + schannel (Windows-native TLS primary backend).** Full HTTP/1.0 + HTTP/1.1 + HTTP/2 + HTTP/3 + FTP + TFTP + SMTP + DICT + MQTT + LDAP + WebSocket stack. Happy Eyeballs v2 on. HAProxy PROXY protocol v1 emitter present. SOCKS4/4a/5/5h full vocabulary. `NO_PROXY` + `.netrc` honored; `HTTP_PROXY`/`HTTPS_PROXY`/WPAD not. mbedTLS v3.6.2 sits beside libcurl as ixwebsocket's SSL backend but is not libcurl's TLS backend (see sibling doc `mbedtls-ixwebsocket-ws.md`). ALL libcurl strings XOR-0xC4 encoded on disk — zero plaintext HTTP/CURL tokens at rest.

**Phase C implication:** CorvusExec runtime.dll does NOT need outbound HTTPS primitives — Potassium.dll makes zero direct calls to any `potassium.pro` endpoint (see `tls-pinning-endpoints.md` §F235). All cloud traffic lives in Potassium.exe. Drop WinHTTP from CorvusExec runtime.dll IAT and move cloud code to `corvus_external/`.

---

## 1. libcurl version pin — 8.13.0-DEV (F263)

Three byte-cited version strings inside Potassium.dll, all XOR-0xC4 obfuscated:

| File offset | Decoded ASCII | Context |
|---|---|---|
| `0x00405057` | `CLIENT libcurl 8.13.0-DEV` | DICT handshake banner |
| `0x004050CF` | `CLIENT libcurl 8.13.0-DEV` | DICT handshake banner (duplicate string, 2nd xref) |
| `0x004050FF` | `libcurl 8.13.0-DEV` | DICT error/auth path |

Zero plain-text occurrences of `curl/`, `libcurl/`, `libcurl-`, `curl_`, `curl/7`, `curl/8` in the binary. Entire libcurl error pool is XOR-0xC4. No older version strings — 0 hits for `8.12.`, `8.11.`, or any `7.x` form. 8.13.0-DEV is the only version present. `-DEV` suffix = untagged master build between upstream 8.13.0 tag (Mar 2026) and 8.14.0. Build from git checkout, not vendor tarball.

---

## 2. Feature set — present (byte-count table) (F263, F43)

All counts from XOR-0xC4 error/log pool. `#ifdef CURL_DISABLE_X` strips strings cleanly; non-zero count = handler linked.

### 2.1 Protocols

| Protocol | Hits | Verdict |
|---|---|---|
| HTTP/1.0 | implicit | linked |
| HTTP/1.1 | 6 | linked |
| HTTP/2 | 4 | linked |
| HTTP/3 | 2 | linked |
| FTP | 30 | linked (dense; primary transfer surface) |
| TFTP | present | linked |
| SMTP | 2 (+`SMTPUTF8` @ `0x00406C49`) | linked |
| DICT | 3 | linked |
| MQTT | 3 | linked |
| LDAP | 2 | linked |

Full 3-version HTTP stack compile-time enabled. HTTP/2 + HTTP/3 impl-lib names stripped (see §2.6).

### 2.2 Auth

| Mechanism | Hits | Note |
|---|---|---|
| NTLM | 11 | |
| SSPI | 13 | Windows SSPI (not GSS-API) |
| GSS- | 7 | GSS prefix |
| SPNEGO | 1 | |
| Kerberos | 0 | via SPNEGO/GSS- |

### 2.3 TLS backends (dual-stack confirmed)

| Backend | Hits | Role |
|---|---|---|
| schannel | 20 (scan cap) | **libcurl primary TLS** — Windows native |
| mbedtls | 20 (scan cap) | ixwebsocket secondary TLS (see sibling doc) |

No OpenSSL, no GnuTLS, no wolfSSL strings — none linked.

### 2.4 Compression

| Library | Hits | Verdict |
|---|---|---|
| zlib | 2 | linked |
| deflate | 1 | linked |
| inflate | 1 | linked |

**No brotli. No zstd** for libcurl's `--with-zstd` (0 hits for `brotli`, `brotlidec`, `br/`, `zstd`, `libzstd`). The ZSTD magic F126 found elsewhere is a DIFFERENT linkage (decoder for one of Potassium's own blobs, NOT libcurl `--with-zstd` and NOT a Luau bytecode decryptor).

### 2.5 Other features

| Feature | Hits | Verdict |
|---|---|---|
| HSTS | 2 | linked |
| websocket | 5 | linked (libcurl's own WS handler, separate from ixwebsocket) |
| CURLOPT_ | 6 | runtime option errors present |

### 2.6 Feature set — absent (zero hits across plain + XOR-0xC4 + UTF-16LE)

| Category | Absent strings | Implication |
|---|---|---|
| Mail receivers | `IMAP`, `POP3` | not linked |
| File transfer alt | `SFTP`, `SCP`, `RTMP` | no libssh2, no RTMP |
| HTTP/2 symbols | `nghttp2`, `nghttp2/` | statically linked + stripped, OR renamed |
| HTTP/3 symbols | `nghttp3`, `ngtcp2`, `quiche`, `nghttp3/` | HTTP/3 strings present without impl-lib banner — same pattern |
| PSL | `libpsl`, `libpsl/`, `PSL/` | no public-suffix cookie handling |
| IDN | `libidn`, `libidn2` | **error `"libcurl lacks IDN support"` @ `0x003FBD88`** |
| Async DNS | `c-ares` | uses threaded-resolver default |
| Resolver meta | `Threaded resolver`, `asynch_resolver`, `AsynchDNS` | banner stripped |
| Alt-Svc | `altsvc` | no Alt-Svc parsing |
| Other TLS | `OpenSSL`, `GnuTLS`, `wolfSSL`, `mbed TLS`, `mbedTLS`, `SChannel`, `Secure Channel` | only lowercase `schannel` + `mbedtls` |
| Version enums | `CURL_VERSION_HTTP2`, `CURL_VERSION_HTTP3`, `CURL_VERSION` | preprocessor stripped `curl_version_info_data` table |
| Proxy flavor | HTTPS-proxy | **error `"libcurl is built without the HTTPS-proxy support"` @ `0x003FF1F8`** |
| Source paths | `/curl-`, `src/curl-` | zero build-path leakage |

Error-string presence = feature compiled OUT. libcurl convention.

---

## 3. Reconstructed configure line (F263)

```
./configure \
  --with-schannel \
  --without-libidn2 --without-libpsl --without-brotli --without-zstd \
  --without-nghttp2 --without-nghttp3 --without-ngtcp2 --without-quiche \
  --without-c-ares \
  --disable-imap --disable-pop3 --disable-rtsp --disable-rtmp \
  --disable-ssh --disable-gopher --disable-telnet --disable-file \
  --disable-https-proxy \
  --enable-smtp --enable-ftp --enable-tftp --enable-dict \
  --enable-mqtt --enable-ldap \
  --enable-websockets \
  --enable-ntlm --enable-sspi \
  --enable-hsts \
  --with-zlib
```

Caveats:
1. `--without-nghttp2` means error strings there but `nghttp2` lib name not → HTTP/2 vendored + symbol-stripped inside MBA-obfuscated body, OR dead code. Prefer (a) because HTTP/2 string count = 4 non-zero.
2. Same reasoning for HTTP/3: 2 hits, no ngtcp2/nghttp3/quiche banners → vendored impl or stub + negotiation fallback. Needs dynamic trace to distinguish.
3. Threaded resolver confirmed NOT c-ares (zero `c-ares` hits), defaults to libcurl's pthread/CreateThread resolver.

---

## 4. HTTP header + User-Agent inventory (F43)

### 4.1 Encoding — every hit decoded via XOR-0xC4

Raw `.rdata` scan for standard HTTP prefixes (`User-Agent:`, `Authorization:`, `Content-Type:`, `Host:`, `Accept:`, `Cookie:`, `Set-Cookie:`, `Connection:`, `Upgrade:`, `Sec-WebSocket-*`) returned **0 plain hits**. Same scan over XOR-0xC4-decoded `.rdata` returns dense clusters.

Byte-cite verification `User-Agent:` template @ `VA 0x1804020B0`:

```
raw:  91 b7 a1 b6 e9 85 a3 a1 aa b0 fe e4 e1 b7 c9 ce
XOR-C4: 55 73 65 72 2d 41 67 65 6e 74 3a 20 25 73 0d 0a = "User-Agent: %s\r\n"
```

### 4.2 User-Agent — what Potassium ships (nothing)

| VA | String | Interpretation |
|---|---|---|
| `0x1804020B0` | `"User-Agent: %s\r\n"` | libcurl full header template with `%s` substitution |
| `0x18047F8E0` | `"User-Agent: "` | ixwebsocket raw prefix (used in WS upgrade handshake) |
| `0x18047F8C8` | `"User-Agent"` | header-name constant |

**No fingerprintable UA literal embedded.** Zero hits raw/XOR-C4 for: `Mozilla`, `Chrome`, `Edge/`, `Safari`, `libcurl/` with version, `libcurl-agent/`, `Firefox`, `WebKit`. `ixwebsocket/` (no version) @ `0x18047FE98` — format fragment, not baked UA; ixws emits `User-Agent: ixwebsocket/<ver>` at runtime via preprocessor define.

**Posture angle:** Potassium's at-rest footprint reveals it speaks HTTP, but **does not reveal what it says it is.** Runtime UA set from `.data` (writable) or Luau-callable primitive. Grep-based YARA signatures keyed on UA literals will miss this binary.

### 4.3 libcurl core HTTP template block (`0x180402A00 — 0x180403100`)

| VA | Decoded template |
|---|---|
| `0x180402A30` | `"Cookie"` |
| `0x180402A38` | `"%.*s:\r\n"` |
| `0x180402A60` | `"If-Modified-Since"` |
| `0x180402A78` | `"If-Unmodified-Since"` |
| `0x180402A90` | `"Last-Modified"` |
| `0x180402AA0` | `"%s: %s, %02d %s %4d %02d:%02d:%02d GMT\r\n"` (date header fmt) |
| `0x180402ACC` | `"Host:"` |
| `0x180402AD8` | `"Host:%s\r\n"` |
| `0x180402AE8` | `"Host: %s%s%s\r\n"` (host only) |
| `0x180402AF8` | `"Host: %s%s%s:%d\r\n"` (host+port) |
| `0x180402B28` | `"Transfer-Encoding:"` |
| `0x180402BF8` | `"Transfer-Encoding: chunked\r\n"` |
| `0x180402C18` | `"Expect"` |
| `0x180402C20` | `"100-continue"` |
| `0x180402C38` | `"Expect: 100-continue\r\n"` |
| `0x180402C50` | `"Content-Length: %lld\r\n"` |
| `0x180402C68` | `"Content-Type: application/x-www-form-urlencoded\r\n"` |
| `0x180402CA0` | `"Cookie: "` |
| `0x180402CF8` | `"%s%s=%s"` (cookie name/value fmt) |
| `0x180402D00` | `"Range"` |
| `0x180402D08` | `"Range: bytes=%s\r\n"` |
| `0x180402D20` | `"Content-Range"` |
| `0x180402D30` | `"Content-Range: bytes 0-%lld/%lld\r\n"` |
| `0x180402E58` | `"Connection: %s%sTE\r\nTE: gzip\r\n"` |
| `0x180402E80` | `"Referer"` |
| `0x180402E88` | `"Referer: %s\r\n"` |
| `0x180402E98` | `"Accept-Encoding"` |
| `0x180402EA8` | `"Accept-Encoding: %s\r\n"` |
| `0x180402EC0` | `"Accept: */*\r\n"` |
| `0x180402ED8` | `"Alt-Used"` |
| `0x180402EE8` | `"Alt-Used: %s:%d\r\n"` |
| `0x180402F00` | `"Proxy-Connection: Keep-Alive\r\n"` |
| `0x180402F20` | `" HTTP/%s\r\n%s%s%s%s%s%s%s%s%s%s%s%s"` (**12-slot request-line composer**) |
| `0x180402F60` | `"HTTP/"` |
| `0x180402F68` | `"RTSP/"` |
| `0x180402F70` | `"Alt-Svc:"` |
| `0x180402F80` | `"Content-Length:"` |
| `0x180402FE8` | `"Content-Type:"` |
| `0x180402FF8` | `"Connection:"` |
| `0x180403008` | `"keep-alive"` |
| `0x180403040` | `"Content-Range:"` |
| `0x180403050` | `"Last-Modified:"` |
| `0x180403060` | `"Location:"` |
| `0x180403070` | `"Proxy-Connection:"` |
| `0x1804030E0` | `"Proxy-authenticate:"` |

### 4.4 Authorization templates (`0x180401050 — 0x1804010B0`)

| VA | Decoded |
|---|---|
| `0x180401064` | `"Digest"` |
| `0x18040106C` | `"Proxy-"` |
| `0x180401078` | `"%sAuthorization: Digest %s\r\n"` |
| `0x180402628` | `"%sAuthorization: Basic %s\r\n"` |
| `0x180402648` | `"Authorization: Bearer %s\r\n"` |
| `0x180402858` | `"Basic "` |
| `0x180402880` | `"Bearer "` |

Potassium uses `Bearer <JWT>` per F176/F238: session JWT from `bin/user.bin` substitutes into `%s`; `CURLOPT_HTTPAUTH = CURLAUTH_BEARER` + `CURLOPT_XOAUTH2_BEARER = <jwt>` emits this header.

### 4.5 ixwebsocket Content-* / MIME cluster (`0x18047F880 — 0x18047FA00`)

| VA | Decoded |
|---|---|
| `0x18047F880` | `"Content-Length"` |
| `0x18047F890` | `"gzip"` |
| `0x18047F898` | `"SYSTEM"` |
| `0x18047F8A0` | `"https"` |
| `0x18047F8A8` | `"Host: "` |
| `0x18047F8B0` | `" HTTP/1.1\r\n"` |
| `0x18047F8BC` | `"Accept"` |
| `0x18047F8C8` | `"User-Agent"` |
| `0x18047F8D4` | `"Origin"` |
| `0x18047F8E0` | `"User-Agent: "` |
| `0x18047F8F0` | `"Origin: "` |
| `0x18047F8FC` | `"://"` |
| `0x18047F900` | `"Content-Type"` |
| `0x18047F918` | `"Location"` |
| `0x18047F924` | `"HEAD"` |
| `0x18047F930` | `"chunked"` |
| `0x18047F938` | `"Transfer-Encoding"` |
| `0x18047F978` | `".html"` |
| `0x18047F980` | `"text/html"` |
| `0x18047F98C` | `".htm"` |
| `0x18047F994` | `".png"` |
| `0x18047F99C` | `".jpg"` |
| `0x18047F9A8` | `"image/png"` |
| `0x18047F9B8` | `"image/jpeg"` |
| `0x18047F9C4` | `".jpeg"` |
| `0x18047F9D0` | `"image/gif"` |
| `0x18047F9DC` | `".gif"` |
| `0x18047F9E8` | `"image/svg+xml"` |
| `0x18047F9F8` | `".svg"` |

### 4.6 HTTP/2 + HTTP/3 (QUIC) support strings

| VA | Decoded |
|---|---|
| `0x1803FC678` | `"Stream error in the HTTP/2 framing layer"` |
| `0x1803FC708` | `"HTTP/3 error"` |
| `0x1803FFDE8` | `"using HTTP/3"` |
| `0x1803FFDEE` | `"HTTP/3"` |
| `0x1803FFDFE` | `"HTTP/2"` |
| `0x180403018` | `"HTTP/1.0 connection set to keep alive"` |
| `0x1804030B8` | `"HTTP/1.1 proxy connection set close"` |

### 4.7 HSTS + alt-svc + cookie cache file banners

| VA | Decoded first-line |
|---|---|
| `0x1803FE400` | `"# Netscape HTTP Cookie File\n# https://curl.se/docs/http-cookies.html\n# This file was generated by libcurl! Edit at your own risk.\n"` |
| `0x180401150` | `"# Your alt-svc cache. https://curl.se/docs/alt-svc.html\n# This file was generated by libcurl! Edit at your own risk.\n"` |
| `0x1804012F0` | `"# Your HSTS cache. https://curl.se/docs/hsts.html\n# This file was generated by libcurl! Edit at your own risk.\n"` |

### 4.8 TLS stack (schannel log sample — 16 banners total; see §5)

### 4.9 HTTP methods

- `"GET "` @ `0x1804028BA`, `0x180480134`
- `"POST "` — not standalone; assembled via `%s` at `0x180402F20`
- `"HEAD"` @ `0x18047F924`
- `"DELETE "`, `"PATCH "`, `"PUT "` — not in `.rdata` (assembled at runtime via %s request line)

### 4.10 What is NOT present

- No `"Mozilla/"`, `"Chrome/"`, `"Safari/"`, `"Edge/"`, `"Firefox"`, `"WebKit"`, `"MSIE"`, `"Trident"`
- No `"libcurl/<version>"` baked UA
- No `"Potassium"` / `"potassium"` / `"POTASSIUM"` brand
- No Discord webhook domain
- No `"roblox.com"`, `"rbxcdn"`, `"robloxlabs"`, `"robloxusercontent"`
- No hardcoded API endpoint (no `"api.gradient"`, `"api.potassium"`, `"getpotassium"`)
- No `"X-API-Key"`, `"X-Auth-Token"`, `"X-Requested-With"`
- No hard-coded bearer/basic auth token value

### 4.11 `.onion` support

- `"Not resolving .onion address (RFC 7686)"` @ `0x180402238`
- `".onion"` @ `0x180402224`
- `".onion."` @ `0x180402230`

libcurl ships RFC 7686 .onion-aware resolver that refuses `.onion` via DNS (prevents DNS leaks to clearnet DNS). Posture tell only, not Tor integration.

### 4.12 127.0.0.1 / localhost hits (libcurl internals)

- `"localhost"` @ `0x1803FE190`
- `"localhost%s"` @ `0x180400030`
- `"127.0.0.1"` @ `0x18047F830`
- `"127.0.0.1/"` @ `0x180409B90`

All libcurl-internal (hostname classification, redirect-to-localhost guard).

---

## 5. schannel surface (F129, F240) — libcurl's TLS backend

### 5.1 schannel string inventory (~85 strings @ `0x180403f78..0x18040b4b0`)

Representative sample (all XOR-C4 encoded):

| VA | Decoded string |
|---|---|
| `0x180403f88` | `schannel: TLS 1.3 not supported on Windows prior to…` |
| `0x180404430` | `schannel: WARNING: This version of Schannel nego…` |
| `0x1804044f0` | `schannel: AcquireCredentialsHandle failed: %s` |
| `0x180404608` | `schannel: using IP address, SNI is not supported` |
| `0x180404670` | `schannel: initial InitializeSecurityContext fail…` |
| `0x1804046a8` | `schannel: SNI or certificate check failed: %s` |
| `0x1804047e8` | `schannel: next InitializeSecurityContext failed:` |
| `0x180404820` | `schannel: %s …  SSL: public key does not match p…` ← **pinning path** |
| `0x180404958` | `schannel: failed to retrieve ALPN result` |
| `0x1804049c0` | `schannel: failed to retrieve remote cert context` |
| `0x180404cd0` | `schannel: ApplyControlToken failure: %s` |
| `0x18040a238` | `schannel: InitializeSecurityContext failed: %s` |
| `0x18040ac28` | `schannel: CA file '%s' is not correctly formatted` |
| `0x18040ad90` | `schannel: added %d certificate(s) from CA file '%s'` |
| `0x18040af48` | `schannel: Null certificate info … 2.5.29.1…` |
| `0x18040b008` | `schannel: connection hostname (%s) matched cert'…` |
| `0x18040b2a8` | `schannel: failed to create certificate chain eng…` |
| `0x18040b4a8` | `schannel: CertGetCertificateChain error mask: 0x…` |

40 total `schannel:` XOR-C4 hits — complete `lib/vtls/schannel*.c` log vocabulary from libcurl 8.x stock. **No `IXSocketSChannel` string anywhere** → schannel is NOT wired into ixws.

### 5.2 SSPI APIs resolved

All via XOR-C4 names in log-format strings; actual IAT thunks XOR-C4'd and unpacked at load time per F152 FNV resolver:

- `AcquireCredentialsHandle` (SSPI acquire)
- `InitializeSecurityContext` (SSPI handshake driver)
- `ApplyControlToken` (TLS close-notify)
- `EncryptMessage` + `DecryptMessage` (record-layer) @ `0x40c6b0`, `0x40c798`
- `QueryContextAttributes` @ `0x40c668`
- `MakeSignature` (TLS Finished / client cert sign)
- `CertGetCertificateChain` (chain build)
- `CertFindExtension`, `CertGetNameString`, `CryptDecodeObjectEx` (cert name / SAN extract — SAN OID `2.5.29.17` at `0x18040af48`)

Plus 40 `schannel` + 13 `SSPI` + `CURLOPT_SSLVERSION` → libcurl's schannel backend is fully wired, statically linked, only libcurl vtls module in binary.

### 5.3 libcurl modern connection-filter API (version pin signal)

`.rdata` 0x3fe400-0x3fe800 XOR-C4'd:
- `"cf_connect()"`, `"cf_connect() -> %d, done=%d"`, `"cf_recv(len=%zu) -> %zd, %d"`
- `"ssl_cf_set_earlydata(len=%zu) -> %zd"`
- `"Server accepted %zu bytes of TLS early data."` / `"Server rejected TLS early data."`
- `"cf_shutdown -> %d, done=%d"`, `"SSL shutdown timeout"`, `"shutdown and remove SSL, start"`
- `"ALPN: asked for '%s' from previous session, but server did not confirm it. Refusing to continue."`

Connection-filter `cf_*` API appeared in **libcurl 7.87.0 (Dec 2022)**, TLS early-data support in **8.x**. Confirms libcurl ≥ 8.x (already pinned to 8.13.0-DEV in §1).

### 5.4 libcurl mbedtls backend ABSENT (F129)

- 0 hits (plain + XOR-C4) for `"mbedtls: "` (classic libcurl mbedtls backend error prefix)
- 0 hits for `"Peer certificate cannot be authenticated"` (libcurl mbedtls backend's `CURLE_PEER_FAILED_VERIFICATION` message)
- 0 hits for `Curl_ssl_mbedtls`, `vtls`, `vtls/`

libcurl does NOT ship both backends. mbedTLS strings in binary all belong to the mbedTLS **library** used only by ixws — no `CURLSSL_BACKEND` runtime switcher, no `curl_global_sslset` call site.

### 5.5 secur32.dll notably absent as a string (F129)

| needle | plain hits | XOR-C4 hits |
|---|---|---|
| `secur32` / `Secur32` / `SECUR32` | 0 | 0 |
| `secur32.dll` (any case) | 0 | 0 |
| `sspicli` | 0 | 0 |
| `sspi.dll` | 0 | 0 |

SSPI APIs present, DLL name absent as plain or single-byte-XOR string. Reconciles with Fork A §F11: IMPORT descriptor DLL-name bytes use per-slot XOR scheme, not flat XOR-C4 key — Fork A's custom decoder recovered 26 DLLs incl. secur32; naive byte scan with key=0xC4 cannot see them. libcurl schannel.c SSPI calls resolve through loader.exe IAT resolver, not Windows loader's normal IMPORT fixup.

### 5.6 Other TLS backends absent (F129)

| needle | plain | XOR-C4 |
|---|---|---|
| `openssl` / `OpenSSL` | 0 | 0 |
| `boringssl` | 0 | 0 |
| `WolfSSL` | 0 | 0 |
| `GnuTLS` | 0 | 0 |
| `NSS` / `nss` | 0 | 0 |
| `IXWEBSOCKET_USE_OPEN_SSL` | 0 | 0 |

Only schannel + mbedTLS. No surprises.

---

## 6. CURLOPT_* usage surface (F41)

Byte-search `87 91 96 88 8B 94 90` (= `CURLOPT` XOR 0xC4) returned **6 hits**:

| VA | File off | Decoded context (post XOR-C4) |
|---|---|---|
| `0x1803ff2f8` | 4,187,384 | `ameter value passed via CURLOPT_SSLVERSION\0…CURL_SSLVERSION_MAX incompatible with CURL_SSLVER…` |
| `0x1803ffd86` | 4,190,086 | `…andidate for reuse and CURLOPT_PIPEWAIT is set` |
| `0x1804022ef` | 4,199,663 | `al\0…Couldn't parse CURLOPT_RESOLVE entry '%s'` |
| `0x180404fb2` | 4,211,122 | `ameter passed via CURLOPT_SSLVERSION\0…schannel:\nFailed to get certificate location or file for` |
| `0x180408a81` | 4,226,177 | `ted parameter to CURLOPT_FTPSSLAUTH: %d\0PROT %c\0Failed to clear the command channel (CCC)` |
| `0x18040a8dd` | 4,233,949 | `ue passed to CURLOPT_SOCKS5_AUTH: %u\0…initial SOCKS5 request` |

Decoded CURLOPT_* set:
- **CURLOPT_SSLVERSION** (TLS version pin)
- **CURLOPT_PIPEWAIT** (HTTP/2 multiplex wait)
- **CURLOPT_RESOLVE** (custom DNS override `host:port:ip`)
- **CURLOPT_FTPSSLAUTH** (FTPS auth method)
- **CURLOPT_SOCKS5_AUTH** (SOCKS5 proxy auth method)

Context strings also surface: `schannel:` (primary TLS backend), `PROT %c` (FTP data channel protection), `CCC` (FTP Clear Command Channel), `initial SOCKS5 request`.

---

## 7. SOCKS + HAProxy + Happy Eyeballs client walk (F251)

### 7.1 Full SOCKS vocabulary — 5 schemes (`0x1803fff68..0x1803fff88`)

| VA | 8-byte slot bytes (XOR 0xC4 → ASCII) | Plaintext |
|---|---|---|
| `0x1803fff68` | `b7 ab a7 af b7 f1 ac c4` → `73 6f 63 6b 73 35 68 00` | `socks5h\0` |
| `0x1803fff70` | `b7 ab a7 af b7 f1 c4 c4` → `73 6f 63 6b 73 35 00 00` | `socks5\0\0` |
| `0x1803fff78` | `b7 ab a7 af b7 f0 a5 c4` → `73 6f 63 6b 73 34 61 00` | `socks4a\0` |
| `0x1803fff80` | `b7 ab a7 af b7 f0 c4 c4` → `73 6f 63 6b 73 34 00 00` | `socks4\0\0` |
| `0x1803fff88` | `b7 ab a7 af b7 c4 c4 c4` → `73 6f 63 6b 73 00 00 00` | `socks\0\0\0` |

Correction to F45: SOCKS5 + SOCKS5h ARE present (F45 was partial read). Full canonical libcurl `proxyschemes[]` layout, 8-byte stride.

Adjacent error templates (XOR 0xC4):
- `Unsupported proxy scheme for '%s'`
- `Unsupported proxy syntax in '%s': %s`
- `Unsupported proxy '%s', libcurl is built without the HTTPS-proxy support.`

→ libcurl **lacks HTTPS-proxy TLS support** (HTTPS-over-proxy tunnel-of-tunnel) but supports CONNECT-method tunneling via plain HTTP proxies.

### 7.2 HAProxy PROXY v1 client surface @ `0x18040a180..0x18040a1cc`

| VA | Plaintext | Purpose |
|---|---|---|
| `0x18040a188` | `HAPROXY\0` | scheme name (data-ref'd from `.data:0x1804de8c0`) |
| `0x18040a190` | `PROXY UNKNOWN\r\n\0` | fallback line when real IP unknown |
| `0x18040a1a0` | `TCP4\0\0\0\0` | IPv4 proto token |
| `0x18040a1a8` | `TCP6\0\0\0\0` | IPv6 proto token |
| `0x18040a1b0` | `PROXY %s %s %s %i %i\r\n\0\0` | format: `<proto> <src_ip> <dst_ip> <src_port> <dst_port>` (libcurl `Curl_haproxy_send()`) |
| `0x18040a1c8` | `HTTP-CONNECT\0\0\0` | CONNECT-method tunnel scheme |
| `0x18040a1d8` | `connect+handshake %s: %dms, 1st data: %dms` | happy-eyeballs timing log |
| `0x18040a208` | `deferred handshake %s: %dms` | happy-eyeballs late-handshake log |
| `0x18040a228` | `all previous attempts failed, starting %s` | happy-eyeballs fallback |
| `0x18040a258` | `hard timeout of %dms reached, starting %s` | happy-eyeballs deadline fire |

**Happy Eyeballs v2 (RFC 8305)** multi-stream connector strings. Potassium's libcurl build has:
- Happy Eyeballs on (IPv4+IPv6 racing with 250ms stagger per libcurl default)
- HAPROXY PROXY protocol v1 emitter
- HTTP-CONNECT method proxy tunneling
- NO HTTPS-proxy TLS wrap

### 7.3 HAProxy xref status (caveat)

`0x18040a188` (HAPROXY scheme name) → referenced from `.data:0x1804de8c0` only (`proxy_schemes[]` entry `{name="HAPROXY", enum=CURLPROXY_HAPROXY}`).

`0x18040a1b0` xref — **REA timed out at 1800s**. Procedure using format string almost certainly `Curl_haproxy_send()` in `lib/connect.c`. Without completed xref trace, cannot byte-pin which Potassium call-site sets `CURLOPT_HAPROXYPROTOCOL=1`.

### 7.4 Why & which endpoint — inference only

Likely GCP pattern: Potassium's backend sits behind own HAProxy fronting Cloud Run services. HAProxy terminates TLS, client's real IP injected into PROXY v1 header for Cloud Run's observability/rate-limiting. Alternative: `CURLOPT_HAPROXYPROTOCOL=1` to work through upstream HAProxy proxying Cloud Run.

Note: `Curl_haproxy_send()` takes `conn->local_ip` from `Curl_getaddrinfo` on local socket — NOT from echo-ip service. IP in PROXY line = local interface (NAT'd private IP, usually). Wrong for "real public IP forwarding" — private IP reaches backend. **Phase C read**: HAProxy emission more likely vestigial (libcurl default that stays on without functional purpose) OR fires with `PROXY UNKNOWN\r\n` fallback.

### 7.5 TCP4 vs TCP6 selection

libcurl's `Curl_haproxy_send()` selects `TCP4`/`TCP6` from `conn->sock_accepted` family (`AF_INET` vs `AF_INET6`). Both branches present; happy-eyeballs likely picks IPv6 first if available.

---

## 8. DNS + proxy env-var surface (F45)

### 8.1 DNS

- `gethostbyname` (XOR-C4 `A3 A1 B0 AC AB B7 B0 A6 BD AA A5 A9 A1`): **0 hits**. Legacy BSD DNS not used.
- `getaddrinfo` (XOR-C4 `A3 A1 B0 A5 A0 A0 B6 AD AA A2 AB`): **2 hits** in `.rdata`:

| VA | Decoded context |
|---|---|
| `0x1803fe4b8` | `s\0\0\0\0\0\0\0getaddrinfo() thread fai[led]` — libcurl Curl_getaddrinfo_ex thread-resolver error |
| `0x1804daa4a` | `fo\0\0b\0getaddrinfo\0,\0WSAE numNetwo[rk...]` — Winsock error-code table entry |

Byte-verify first hit (bytes `0x1803fe4b0..0x1803fe4d0`):
```
B7 C4 C4 C4 C4 C4 C4 C4 A3 A1 B0 A5 A0 A0 B6 AD
AA A2 AB EA F0 EA C4 B0 A6 B6 A1 A5 A0 C4 A2 A5
```
XOR-0xC4: `s\0\0\0\0\0\0\0getaddrinfo().\0thread fai`

Resolution lane = modern Winsock `getaddrinfo` on worker thread (libcurl thread_resolver).

### 8.2 c-ares (false positive)

XOR-C4 `A5 B6 A1 B7 9B` (`ares_`): 1 hit — inside mbedTLS `key_shares_ext` where `ares_` appears mid-word as `key_sh`**`ares_`**`ext`. Not a c-ares symbol. mbedTLS linked for TLS 1.3 key-share parsing; c-ares not linked.

### 8.3 Proxy env-var surface

- `NO_PROXY` (XOR-C4 `8A 8B 9B 94 96 8B 9C 9D`): **1 hit** @ `0x180400060`.

Byte-verify (bytes `0x180400058..0x180400080`):
```
C4 C4 C4 C4 C4 C4 C4 C4 8A 8B 9B 94 96 8B 9C 9D
C4 C4 C4 C4 EA AA A1 B0 B6 C7 C4 C4 C4 C4 C4 C4
87 AB B1 A8 A0 AA E3 B0
```
XOR-0xC4: `\0\0\0\0\0\0\0\0 N O _ P R O X Y \0\0\0\0 . n e t r \x03 \0\0\0\0\0\0 C o u l d n '  t`

`.netrc` literal + trailing length/sentinel + libcurl error table. **Potassium's HTTP stack honors `NO_PROXY` env + `.netrc`.** Normal libcurl behavior.

### 8.4 Absent env vars

| XOR-C4 pattern | Meaning | Hits |
|---|---|---|
| `8C 90 90 94 9B 94 96 8B 9C 9D` | `HTTP_PROXY` | **0** |
| `8C 90 90 94 97 9B 94 96 8B 9C 9D` | `HTTPS_PROXY` | **0** |
| `B3 B6 B4 A5 B6` | `wpad` (lowercase) | 0 |
| `93 96 94 85` | `WPAD` (uppercase) | 0 |

Does **not** read `HTTP_PROXY`/`HTTPS_PROXY`, does **not** do WPAD autodetection. libcurl config choice — curl handles built without `CURLOPT_PROXY` relying on env vars; proxy config (if any) comes from config JSON, command-line, or absent. Only `NO_PROXY` exclusion honored.

### 8.5 CURLOPT_PROXY_SSL_* presence

XOR-C4 decode of `.rdata` near `0x1803ff2c0`:
```
SSL-PROXY\0\0\0\0\0\0\0Unrecognized parameter via passed via CURLOPT_
```
Standard libcurl error for unknown `CURLOPT_` option — `SSL-PROXY` prefix hints at `CURLOPT_PROXY_SSL_*` options.

### 8.6 XOR-0xC4 reference table (for reproducibility)

| ASCII | hex | XOR-C4 |
|---|---|---|
| `g` | 0x67 | 0xA3 |
| `e` | 0x65 | 0xA1 |
| `t` | 0x74 | 0xB0 |
| `h` | 0x68 | 0xAC |
| `o` | 0x6F | 0xAB |
| `s` | 0x73 | 0xB7 |
| `b` | 0x62 | 0xA6 |
| `y` | 0x79 | 0xBD |
| `n` | 0x6E | 0xAA |
| `a` | 0x61 | 0xA5 |
| `m` | 0x6D | 0xA9 |
| `N` | 0x4E | 0x8A |
| `O` | 0x4F | 0x8B |
| `_` | 0x5F | 0x9B |
| `P` | 0x50 | 0x94 |
| `R` | 0x52 | 0x96 |
| `X` | 0x58 | 0x9C |
| `Y` | 0x59 | 0x9D |
| `H` | 0x48 | 0x8C |
| `T` | 0x54 | 0x90 |
| `S` | 0x53 | 0x97 |
| `W` | 0x57 | 0x93 |
| `w` | 0x77 | 0xB3 |
| `p` | 0x70 | 0xB4 |
| `d` | 0x64 | 0xA0 |
| `c` | 0x63 | 0xA7 |
| `k` | 0x6B | 0xAF |
| `r` | 0x72 | 0xB6 |
| `4` | 0x34 | 0xF0 |
| `5` | 0x35 | 0xF1 |
| `i` | 0x69 | 0xAD |
| `f` | 0x66 | 0xA2 |
| `.` | 0x2E | 0xEA |
| `0` | 0x30 | 0xF4 |
| `\0` | 0x00 | 0xC4 |

Any analyst reopening Potassium.dll can reproduce every search by XOR-ing plaintext against 0xC4 and calling REA `search_bytes`.

---

## 9. SMTP state-machine — FUN_180343AE0 confirmed libcurl, NOT Luau cb (F153)

**Verdict: CONFIRMED libcurl `smtp_statemach_act` dispatcher. NOT a Luau cb.preresume handler.**

F31 falsification of Plan §1 cb-install anchor `0x1803423D0` is sealed: that byte-sequence `48 89 87 F8 06 00 00` writes into `Curl_easy->conn` sibling-struct field `+0x6F8` (libcurl SMTP SASL / auth-state pointer), coincidence with Luau `global_State::preresume` byte offset.

### 9.1 Procedure facts

```
procedure_info("0x180343AE0"):
  name           = FUN_180343ae0
  entry          = 0x180343ae0
  length         = 1446 bytes
  body range     = [0x180343ae0, 0x180344085)
  basic blocks   = 91
  signature      = ulonglong FUN_180343ae0(longlong param_1, longlong param_2)
```

`param_1` = `Curl_easy *data`; `param_2` = `smtp_conn *conn`.

### 9.2 Smoking gun #1 — state field at `+0x738` dispatched 0..0xC (13 states, libcurl `smtpstate`)

```c
switch(*(undefined4 *)(param_2 + 0x738)) {
  case 1:   // SMTP_SERVERGREET
  case 2:   // SMTP_EHLO
  case 3:   // SMTP_HELO
  case 4:   // SMTP_STARTTLS
  case 6:   // SMTP_AUTH
  case 7:   // SMTP_COMMAND
  case 8:   // SMTP_MAIL
  case 9:   // SMTP_RCPT
  case 10:  // SMTP_DATA
  case 0xb: // SMTP_POSTDATA
  default:  // SMTP_STOP / SMTP_QUIT reset path
}
```

Matches 1-for-1 the libcurl `smtpstate` enum (lib/smtp.h). `+0x738` in `smtp_conn` IS `smtpstate state`.

### 9.3 Smoking gun #2 — SMTP response codes as literals

| Literal | Meaning | Site |
|---|---|---|
| `0xdc` = 220 | "Service ready" | case 4 (STARTTLS) |
| `0x162` = 354 | "Start mail input" | case 10 (DATA) |
| `0xfa` = 250 | "Requested mail action okay" | case 0xb (POSTDATA) |
| `0x229` = 553 | "Requested action aborted" | case 7 (COMMAND) |

RFC-defined SMTP codes. Not Luau opcodes.

### 9.4 Smoking gun #3 — libcurl error string decode

`DAT_180407ae0` raw bytes XOR 0xC4:
```
"Got unexpected smtp-server respo[nse]"
```
Verbatim libcurl `lib/smtp.c` log string.

### 9.5 Smoking gun #4 — State-name lookup table at `0x180407790`

Indexed by `state * 8`, produces qword string pointers to names array (`"STOP","SERVERGREET","EHLO","HELO","STARTTLS","UPGRADETLS","AUTH","COMMAND","MAIL","RCPT","DATA","POSTDATA","QUIT"`).

### 9.6 Smoking gun #5 — Handler vtable assignment

```c
*(undefined **)(lVar10 + 0x3b0) = &DAT_180407900;  // conn->handler = &Curl_handler_smtp(s)
```
libcurl pattern: on upgrade-TLS success, connection's `handler` field swapped to SMTPS handler struct.

### 9.7 Smoking gun #6 — CURLE_* error codes returned

| Return | CURLE name |
|---|---|
| 8 | CURLE_WEIRD_SERVER_REPLY |
| 9 | CURLE_REMOTE_ACCESS_DENIED |
| 0x37 = 55 | CURLE_SEND_ERROR / CURLE_RECV_ERROR |
| 0x40 = 64 | CURLE_USE_SSL_FAILED |
| 0x43 = 67 | CURLE_LOGIN_DENIED |

Zero overlap with Luau runtime error codes.

### 9.8 F31 falsification — now sealed

| Prior claim (Plan §1) | Byte truth |
|---|---|
| `0x1803423D0`: `mov [rdi+0x6F8], rax` installs Luau `cb.preresume` | **WRONG.** Writes into `Curl_easy*` → embedded `SASL *` or auth state pointer at offset `+0x6F8` |
| FUN_180343AE0 is Luau preresume handler | **WRONG.** FUN_180343AE0 is `smtp_statemach_act`, called from libcurl's `multi_runsingle` → `Curl_conncontrol` event loop |
| `rdi` at `0x1803423D0` = Luau `global_State*` | **WRONG.** `rdi` at that site = `Curl_easy*` |

### 9.9 The coincidence explained

`Curl_easy->conn` struct has offset region `+0x6A8..+0x6F8` storing SASL mechanism state, challenge buffer pointer, response state. libcurl SASL init writes:

```
conn->sasl.resetprefs = 0;      // conn + 0x6A8 (NULL — matches cb.interrupt=NULL byte sequence)
conn->sasl.authmechs  = authm;  // conn + 0x6B8 (userthread byte pattern)
conn->sasl.prefmech   = prefm;  // conn + 0x6F8 (preresume byte pattern)
```

Luau `global_State::cb` has the SAME offsets per `Offsets/*.md`. Byte-level this pattern matched; semantic-level it was libcurl.

**Methodology lesson:** byte-pattern alone cannot confirm cb-install. Must also verify (a) containing procedure is NOT a libcurl state dispatcher, (b) containing procedure does NOT reference libcurl strings or `Curl_handler` vtables, (c) `reg` at write site chains to Luau `global_State`, NOT `Curl_easy`.

**Plan §1 "0x1803423D0 cb.preresume install" row retracted.** Also likely libcurl-adjacent: `0x18034C2DF` + `0x18034C2E6`.

---

## 10. HttpGet (sUNC) — lambda layout + unreachable body (F159)

### 10.1 TL;DR

- **`MiscFuncs::HttpGet(lua_State*) -> int`** exists as C-closure dispatcher. Byte-cited at file offsets `0x4df830` + `0x4e7c40` (`.data`, VAs `0x1804e0e30` + `0x1804e9240`). Both are MSVC `_TypeDescriptor.name` fields.
- Backing shape: **`std::_Func_impl_no_alloc<<lambda_2>, int, lua_State*>`** — `std::function` SBO wrapper around captured lambda.
- At least **two nested lambdas** inside `HttpGet`: `<lambda_2>` and `<lambda_11>` (indices visible in mangled name). Classic libcurl pattern = write callback + header callback.
- **operator() body UNREACHABLE at rest.** Evidence: zero 8-byte-pointer AND zero 4-byte-RVA references to either `_TypeDescriptor` anywhere in the 10.5 MB image; `pVFTable` fields 8-byte-unaligned (`0x180485B63`, `0x180435B78`) → obfuscated / XOR-keyed; `.text` entropy 6.30–6.55 over 4 MB → MBA / VM-dispatch obfuscation.

### 10.2 Binary posture quick-check

```
sections (PE32+, x86_64, image_base=0x180000000)
  .text    va=0x00001000 vsz=0x003e9c41 raw=0x00000400 rsz=0x003e9e00  ch=0x60000020  (RX)
  .rdata   va=0x003eb000 vsz=0x000f2748 raw=0x003ea200 rsz=0x000f2800  ch=0x40000040  (R)
  .data    va=0x004de000 vsz=0x0001b0e8 raw=0x004dca00 rsz=0x0000ba00  ch=0xc0000040  (RW)
  .pdata   va=0x004fa000 vsz=0x00020a84 raw=0x004e8400 rsz=0x00020c00  ch=0x40000040  (R)
  .rsrc    va=0x0051b000 vsz=0x000000f8 raw=0x00509000 rsz=0x00000200
  .reloc   va=0x0051c000 vsz=0x00006338 raw=0x00509200 rsz=0x00006400
```

`.text` entropy map (128-KB chunks, Shannon bits/byte):

```
rva=0x00001000  H=5.874   <- MSVC DllMain shell region
rva=0x00021000  H=5.335
rva=0x00041000  H=5.650
rva=0x00061000  H=5.931
rva=0x00081000  H=6.195
rva=0x000a1000  H=6.452
rva=0x000c1000  H=6.547   <- obfuscated body begins
rva=0x000e1000  H=6.533
...  (mean ~6.4 across rva=0xa1000 — 0x3e1000, 4 MB of obfuscated code)
rva=0x003e1000  H=5.592   <- tail normal
```

Mean ~6.4 inconsistent with raw-packed data (~7.9) and plaintext MSVC code (~5.7). Signature of MBA / VM-dispatcher obfuscation on real x64 code, matching Hyperion `.byfron` posture (H=6.77, MEMORY #14). Actual operator() body lives in H=6.4 region; without runtime decrypt step its instruction stream is not statically meaningful.

### 10.3 TD1 — direct lambda type descriptor

**Location:** file offset `0x4df820`, VA `0x1804e0e20`, section `.data`.

Raw bytes of `_TypeDescriptor` struct:
```
0x4df820: 63 5b 48 80 01 00 00 00     // pVFTable = 0x180485B63  <-- 8-byte UNALIGNED
0x4df828: 00 00 00 00 00 00 00 00     // spare = 0
0x4df830: 2e 3f 46 41 3c 71 66 72    .?FA<qfr
0x4df838: 67 69 66 5f 37 3e 40 3f    gif_7>@?
0x4df840: 36 3f 3f 3f 57 3c 71 66    6???W<qf
0x4df848: 72 67 69 66 5f 36 36 3e    rgif_66>
0x4df850: 40 3f 36 3f 3f 4d 79 79    @?6??Myy
0x4df858: 75 4c 6a 79 40 52 6e 78    uLjy@Rnx
0x4df860: 68 4b 7a 73 68 78 40 40    hKzshx@@
0x4df868: 44 46 4d 55 4a 46 5a 71    DFMUJFZq
0x4df870: 7a 66 5f 58 79 66 79 6a    zf_Xyfyj
0x4df878: 40 40 40 45 40 56 4a 47    @@@E@VJG
0x4df880: 46 40 43 45 40 00          F@CE@\0
```

Caesar-5 decode:
```
.?AV<lambda_2>@?1???R<lambda_11>@?1??HttpGet@MiscFuncs@@YAHPEAUlua_State@@@Z@QEBA@XZ@
```

TD describes the innermost `<lambda_2>` class nested inside `<lambda_11>`, both inside `int MiscFuncs::HttpGet(lua_State*)`. Curl callback lambda (write or header), captured by outer `lambda_11`.

### 10.4 TD2 — `std::_Func_impl_no_alloc` wrapper descriptor

**Location:** file offset `0x4e7c30`, VA `0x1804e9240`, section `.data`.

```
0x4e7c30: 78 5b 43 80 01 00 00 00     // pVFTable = 0x180435B78  <-- 8-byte UNALIGNED
0x4e7c38: 00 00 00 00 00 00 00 00     // spare = 0
0x4e7c40: 2e 3f 41 56 3f 24 5f 4b    .?AV?$_K    <-- ".?AV" plaintext, rest cipher
...  (full cipher block preserved — Caesar+5 decode follows)
0x4e7cb8: 78 79 69 40 40 00          std@@\0  <-- "xyi" = Caesar+5 of "std"
```

Caesar-5 decode:
```
.?AV?$_Func_impl_no_alloc@V<lambda_2>@?1???R<lambda_11>@?1??HttpGet@MiscFuncs@@YAHPEAUlua_State@@@Z@QEBA@XZ@HPEAU5@PEAH@std@@
```

TD describes `std::function` SBO storage node `std::_Func_impl_no_alloc<<lambda_2>, int, lua_State*>` — the type Potassium uses to register HttpGet C-closure with Luau (`std::function<int(lua_State*)>` whose stored target is the captured lambda).

### 10.5 Semantic reconstruction (approach, not copy — DMCA §1201(f))

```cpp
// pseudo-reconstruction — interop research
int MiscFuncs::HttpGet(lua_State* L) {              // [lambda_11 scope]
    const char* url = luaL_checkstring(L, 1);
    std::string body;
    auto write_cb = [&body](char* p, size_t n){     // [lambda_2]  <-- TD1 describes this
        body.append(p, n); return n;
    };
    std::function<int(lua_State*)> dispatch =       //              <-- TD2 is this type
        [url, &body, &write_cb](lua_State* L2) { /* curl setup */ return 1; };
    // ... curl_easy_init / setopt / perform / cleanup ...
}
```

`<lambda_2>` = write callback. `<lambda_11>` = outer `HttpGet` body lambda. `std::_Func_impl_no_alloc` wrapper = how `<lambda_2>` passed into libcurl's `CURLOPT_WRITEFUNCTION` while retaining capture lifetime.

### 10.6 Why operator() body is unreachable at rest — 3 independent reasons

**(a) No references to either `_TypeDescriptor` anywhere in image.** Scanned 10,548,736 bytes for:
- 8-byte LE absolute pointers to TD1 VA `0x1804e0e20` → **0 hits**
- 8-byte LE absolute pointers to TD2 VA `0x1804e9240` → **0 hits**
- 4-byte LE RVAs to TD1 (`0x4e0e20`) → **0 hits** (full file)
- 4-byte LE RVAs to TD2 (`0x4e9230`) → **0 hits** (full file + 4-byte-aligned `.rdata` sweep)

Normal MSVC x64: each `_TypeDescriptor` referenced by ≥1 `_RTTICompleteObjectLocator` (as 4-byte RVA in `.rdata`), COL pointed to from vtable slot `[-1]` (as 8-byte absolute). COL → vtable → operator() chain is only way to reach lambda's call code statically. **Potassium has broken this chain at rest.**

**(b) `pVFTable` fields unaligned → encrypted / transformed.**
```
TD1 pVFTable = 0x180485B63   (ends ...63 — not 8-byte aligned)
TD2 pVFTable = 0x180435B78   (ends ...78 — not 8-byte aligned)
```
Real `type_info` vtable VA is 8-byte aligned (MSVC `__declspec(align(8))` on COMDATs). Two values differ, impossible for standard MSVC binary — exactly **one** `type_info` vtable (`??_7type_info@@6B@`) shared by every `_TypeDescriptor`. Potassium stores obfuscated `pVFTable` patched at runtime.

**(c) `.text` entropy 6.30–6.55 → MBA / VM-dispatcher obfuscation.** See §10.2.

### 10.7 libcurl options/callbacks enum status — zero at rest

Scanned full file for plaintext tokens:

| Token | Plaintext hits | XOR-0xC4 hits |
|---|---|---|
| `curl_easy_setopt` | 0 | 0 |
| `curl_easy_init` | 0 | 0 |
| `curl_easy_perform` | 0 | 0 |
| `CURLOPT_URL` | 0 | 0 |
| `CURLOPT_WRITEFUNCTION` | 0 | 0 |
| `CURLOPT_HTTPHEADER` | 0 | 0 |
| `CURLOPT_USERAGENT` | 0 | 0 |
| `CURLE_OK` | 0 | 0 |
| `CURLE_` | 0 | 2 (`0x404ac0`, `0x40a0b9`) |
| `libcurl` | 0 | 9+ (`0x3fada7`, `0x3fb27a`, `0x3fb31b`, `0x3fbd88`, `0x3fd662`, `0x3ff1f8`, `0x4003a5`, `0x40053f`, `0x401014`, ...) |
| `mbedtls` | 0 | 9+ (`0x40e356`, `0x40e3a1`, `0x40e3ba`, `0x40e3d8`, `0x40e3ee`, `0x40e471`, `0x40edb4`, `0x422fd4`, `0x423160`, ...) |
| `HTTP/1.1` | 0 | 6 (`0x401928`, `0x4022b8`, `0x408f09`, `0x47eab1`, `0x47f3e8`, `0x47f452`) |
| `HTTP/2` | 0 | 4 (`0x3fb88c`, `0x3feffe`, `0x4024d2`, `0x40254b`) |
| `https://` | 0 | 5 (`0x3fd61e`, `0x400366`, `0x400503`, `0x454df7`, `0x47f630`) |
| `http://` | 0 | 1 (`0x47f640`) |
| `User-Agent` | 0 | 3 (`0x4012b0`, `0x47eac8`, `0x47eae0`) |
| `Content-Type` | 0 | 7 (`0x3fdc88`, `0x401e68`, `0x4021e8`, `0x403750`, `0x408710`, `0x408730`, `0x47eb00`) |
| `Accept-Encoding` | 0 | 2 (`0x402098`, `0x4020a8`) |

**libcurl statically linked**, `mbedtls` TLS stack (plus schannel per F77), `IXWebSocket v11.4.6` wraps WS. All plaintext at runtime after `.rdata` XOR-0xC4 decrypt pass.

libcurl callback registration CANNOT be enumerated statically: `curl_easy_setopt` call sites use byte-encoded (hashed FNV-1a) resolver lookups per F23; `CURLOPT_*` integer constants are inline immediates (not strings); write/header callback function pointers are references into `.text` (obfuscated).

### 10.8 sUNC vocabulary spot-check (Caesar+5 forward scan)

| sUNC name | Caesar+5 cipher | Cipher hits | Plain hits |
|---|---|---|---|
| `HttpGet` | `MyyuLjy` | 2 (`0x4df855`, `0x4e7c7c`) | 0 |
| `MiscFuncs` | `RnxhKzshx` | 2 (`0x4df85d`, `0x4e7c84`) | 0 |
| `Request` | `Wjvzjxy` | 2 | 0 |
| `Instance` | `Nsxyfshj` | 3 | 0 |

2-count on `HttpGet`/`MiscFuncs` matches two-TD pattern (TD1 direct lambda + TD2 `std::_Func_impl_no_alloc` wrapper). `Instance` 3-count suggests three TD variants (plain class, pointer, SBO wrapper).

Additional XOR-0xC4 plaintext token: `GetAsync` plaintext in `.rdata` @ file offset `0x4da2be` (VA `0x1804db0be`) — likely `HttpGetAsync` or `instance:GetAsync` helper.

### 10.9 Phase C constraints for HttpGet (6 concrete)

1. **No code to copy.** `operator()` byte-unreachable at rest; exact `curl_easy_setopt` enum set not derivable. Design from libcurl public API + IXWebSocket/vcpkg source (DMCA §1201(f)). Never replay Potassium's plaintext bytes even if runtime dump leaks them.
2. **Posture match is the bar**, not byte parity. Visible shape: zero plaintext `curl_easy_setopt`/`CURLOPT_*`/`CURLE_` strings, zero plaintext class names like `MiscFuncs`/`HttpGet`, TD names absent or Caesar+5-encoded, pVFTable absent or transformed.
3. **sUNC vocabulary encoding = Caesar+5 on letters AND digits.** Post-link obfuscation pass shifts letters +5 mod 26 and digits +5 mod 10. `.?AV`/`.?AU` MSVC prefix MAY be plaintext (TD2) or encoded (TD1) — both valid. Mixing across TDs defeats single-rule RTTI scan.
4. **Minimum lambdas per HTTP primitive = 2.** TD1 identifies innermost lambda (likely `CURLOPT_WRITEFUNCTION`); outer `<lambda_11>` = body closure. Use `std::function<int(lua_State*)>` SBO (`_Func_impl_no_alloc` on MSVC) to match TD2 mangle.
5. **libcurl statically linked**, strings in `.rdata` XOR-0xC4-encoded post-link. `libcurl`/`mbedtls`/`IXWebSocket` all static; build-time step walks `.rdata` after link and XOR-keys plaintext ASCII runs ≥6 chars. Runtime: `xor rax, 0xC4` one-shot before use. Already have this primitive in archived iter499 (post-link pass tooling).
6. **Vtable `pVFTable` must be transformed.** Don't leave canonical `type_info` vtable VAs at rest. Options: (a) XOR-keyed VA decrypted at RTTI-dispatch time (replace `__RTtypeid` with own); (b) null field + dynamic installation; (c) point to dummy address and patch in `DllMain`. Byte evidence doesn't say which Potassium uses, only that field is 8-byte-unaligned.

### 10.10 Unresolved for HttpGet

- Exact XOR/additive key for Potassium's `pVFTable` obfuscation. Needs captured-at-runtime value to diff.
- Exact libcurl option enum sequence set by `operator()`. Unreachable at rest.
- The third lambda (progress/read callback), if present. Mangle only mentions `<lambda_2>` and `<lambda_11>`.
- Whether `HttpGet` returns string via `lua_pushlstring(L, body.data(), body.size())` or table. Mangle says `YAH` (int return); stack-side layout not statically derivable.

---

## 11. iphlpapi usage audit (F130) — NEGATIVE

### 11.1 Verdict

**Potassium.dll does NOT use iphlpapi.** Zero byte-level evidence across every encoding. Fork A's authoritative 26-DLL imports JSON does not list it. HWID-via-MAC-address and proxy-via-routing-table primitives, if present, use different API family.

### 11.2 Searches (all empty)

| # | Search | Result |
|---|---|---|
| 1 | `search_strings` literal `iphlpapi` case-insensitive | zero hits |
| 2 | `search_strings` literal `GetBestInterface` case-insensitive | zero hits |
| 3 | `search_strings` literal `GetIpAddr` case-insensitive | zero hits |
| 4 | `search_strings` literal `GetAdaptersAddresses` case-sensitive | zero hits |
| 5 | `search_strings` literal `GetAdaptersInfo` case-sensitive | zero hits |
| 6 | `search_bytes` XOR-0xC4("iphlpapi") = `AD B4 AC A8 B4 A5 B4 AD` | zero hits, full 5,375,288 bytes |
| 7 | `search_bytes` XOR-0xC4("IPHLPAPI") = `8D 94 8C 88 94 85 94 8D` | zero hits, full image |
| 8 | `search_bytes` XOR-0xC4("iphlpapi.dll") = `AD B4 AC A8 B4 A5 B4 AD EA A0 A8 A8` | zero hits, full image |
| 9 | Grep over Fork A's `2026-11-29-potassium_imports.json` (26-DLL IAT) | zero hits |
| 10 | Grep over raw REA `inspect_pe_imports` dump (399,446-char JSON) | zero hits `[Ii][Pp][Hh][Ll][Pp][Aa][Pp][Ii]` |

### 11.3 Reconciling with F64

Fork F64 listed `iphlpapi` in its "31-DLL runtime import surface" summary. That claim does NOT survive this fork's byte search. F64 may have grouped a similar-looking XOR-C4 cluster incorrectly, or referenced a sibling binary. In this SHA256 the string is absent. Trust **Fork A's imports JSON** (26-DLL list) and this fork's byte search over F64's prose.

### 11.4 Hypothesis status

| Hypothesis | Verdict |
|---|---|
| iphlpapi for HWID-via-MAC (GetAdaptersAddresses → MAC → hash) | FALSIFIED. HWID uses CPUID / SMBIOS / volume serial / registry MachineGuid path. |
| iphlpapi for routing-table proxy detection | FALSIFIED. DNS/proxy via libcurl or schannel paths. |
| iphlpapi lazy-resolved via FNV-1a hash (no at-rest string) | Theoretically possible but DLL-name string must exist somewhere for loader; no XOR-C4 variant found. Low residual risk. |

### 11.5 Caveats

- XOR key assumed single-byte 0xC4. Two-byte/offset-dependent key could hide name; prior forks (F07, F64) validated 0xC4 over 14,681 strings → low residual risk.
- 5,375,288-byte search block = full loaded image. Complete coverage, not sampling.

---

## 12. Phase C recipe — CorvusExec parity

For CorvusExec: match this libcurl surface:

1. **Pin libcurl 8.13.0-DEV or newer** in build recipe. Build from master, same `-DEV` suffix pattern. Pin git SHA, not just version tag.
2. **Configure flags**: copy the reconstructed line in §3. `--with-schannel` (NOT OpenSSL); `--without-libidn2 --without-libpsl --without-brotli --without-zstd --without-c-ares`; `--disable-imap --disable-pop3 --disable-rtsp --disable-ssh --disable-https-proxy`; `--enable-smtp --enable-ftp --enable-dict --enable-mqtt --enable-ldap --enable-websockets`.
3. **XOR-0xC4 the error string pool at link time**: match post-build XOR-C4 pass on identified libcurl strings, OR compile libcurl with custom `CURL_DISABLE_VERBOSE_STRINGS=1` + strip error pool entirely. Option (b) safer for YARA invisibility — zero strings = nothing to flag. Potassium chose (a) to keep debug utility. Our hide-don't-fight stance (MEMORY #20) argues (b).
4. **TLS**: single-stack schannel. Do NOT dual-stack with mbedTLS unless CorvusExec also ships ixwebsocket.
5. **UA injection path = `.data` + runtime `%s`**. Don't bake UA into `.rdata` literal. Use `CURLOPT_USERAGENT` set at startup from decrypted `.data` slot (or script input).
6. **No endpoint strings in `.rdata`**. Assemble hostnames/API paths at runtime or decrypt from `.data`.
7. **DNS primitive**: use libcurl thread-resolver (`CURLOPT_RESOLVE` + default sync `getaddrinfo`). Do NOT link c-ares.
8. **Proxy policy**: honor `NO_PROXY` only; do not read `HTTP_PROXY`/`HTTPS_PROXY`; do not do WPAD.
9. **HAProxy PROXY v1**: leave in (default libcurl). Set `CURLOPT_HAPROXYPROTOCOL=0` explicitly in corvus_external HTTP client to avoid emitting header.
10. **Happy Eyeballs**: leave on (libcurl default).
11. **SOCKS surface**: link libcurl with `--enable-proxy --enable-socks` (default). YARA-visible: 5 scheme strings. XOR-C4 post-link pass covers them.
12. **No HTTPS-proxy**: matches Potassium's "libcurl built without the HTTPS-proxy support" error template presence.
13. **No iphlpapi**: match Potassium's posture. If future UNC needs network-interface data, source through non-iphlpapi path or route to external loader.

---

## 13. Open threads

- Which libcurl handle is the Google-Trust-Services-pinned one, which host is it talking to (F42 was looking at ixws endpoints — different leaf, see sibling doc `tls-pinning-endpoints.md`).
- Whether `curl_easy_setopt(CURLOPT_SSL_BACKEND, ...)` is called at runtime (requires call-site trace in XOR-C4 code — needs Fork F23 FNV resolver output cross-ref).
- libcurl-ixwebsocket interplay: both link mbedtls strings. If libcurl uses schannel and ixws uses mbedtls, why 20+ mbedtls error hits? Possible overlap: ixws also uses libcurl for HTTP handshake upgrade.
- HTTP/2 + HTTP/3 implementation library pinning — strings present, impl-lib names stripped. Needs dynamic test.
- `SMTP` + `MQTT` + `LDAP` live surface — compiled in but may be inherited from unstripped stock libcurl build. Needs call-site xrefs to `curl_easy_perform`.
- Byte-read confirmation on PROXY protocol v2 signatures near `0x18040a160`.
- `CURLOPT_PROXY_SSL_*` enumeration near `0x1803ff2c0`.
- `curl_easy_setopt` wrapper location — XOR-C4 search inconclusive.

---

## 14. Evidence provenance

All byte citations derived from SHA256 `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233`. Reproducible with:

```python
# python3 (3.10+)
path = r"C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll"
d = open(path, "rb").read()
# To hunt string S, search BOTH:
#   d.find(S.encode())                            # plain
#   d.find(bytes(b ^ 0xC4 for b in S.encode()))   # XOR-0xC4
```

REA evidence IDs preserved in `_sources/` subdir F-files. Scripts in session scratchpad: `f159_scan.py`, `f159_pe.py`, `f159_rva.py`, `f159_finalize.py`, `f263_scan.py`, `f263_scan2.py`.

## 15. Source map

| Section | Source F-file |
|---|---|
| §1 version | F263 |
| §2 feature set | F263 + F43 |
| §3 configure line | F263 |
| §4 HTTP headers | F43 |
| §5 schannel surface | F129 + F240 |
| §6 CURLOPT_* | F41 |
| §7 SOCKS + HAProxy + Happy Eyeballs | F251 |
| §8 DNS + proxy env | F45 |
| §9 SMTP falsification | F153 |
| §10 HttpGet lambdas | F159 |
| §11 iphlpapi negative | F130 |
| §12 Phase C recipe | aggregated |
