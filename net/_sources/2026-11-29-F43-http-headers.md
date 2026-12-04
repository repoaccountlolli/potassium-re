---
date: 2026-11-29
scope: F43 — HTTP headers + User-Agent string inventory in Potassium.dll
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll (10,548,736 B)
method: XOR-0xC4 decode of entire .rdata (VA 0x1803EB000, raw 0x3EA200, size 0xF2800)
dmca: § 1201(f) interop research
---

# F43 — Potassium.dll HTTP header + User-Agent inventory

## TL;DR

- **Raw `.rdata` holds ZERO plaintext HTTP tokens**. Every header template, HTTP verb, TLS banner, cookie string lives XOR-0xC4-encoded on disk. Confirms F07/F16 — `.rdata` is wholly XOR-C4'd.
- **The embedded HTTP stack is libcurl + ixwebsocket + schannel** (Windows native TLS). mbedTLS banner only present via Fork F07's earlier assertion-string capture; schannel is the live TLS client here.
- **ZERO hard-coded User-Agent literal.** `User-Agent: %s\r\n` is a template (`VA 0x1804020B0`) + bare `"User-Agent: "` prefix (`0x18047F8E0`). Potassium supplies the UA string at runtime; at rest there is no fingerprinted Mozilla/Chrome/libcurl UA value to grep for.
- **ZERO brand strings.** No `Potassium`, `potassium`, `POTASSIUM`, `getpotassium`, `api.potassium`, etc. anywhere in `.rdata` under plain or XOR-C4 encoding. Fully libcurl + ixwebsocket surface.
- **ZERO hard-coded backend hosts.** No Discord webhook domain, no API endpoint, no activation host, no auth server hostname.
- **Supports:** HTTP/1.0, HTTP/1.1, HTTP/2, HTTP/3 (QUIC), WebSocket RFC 6455, FTP (libcurl default build), RTSP, cookies, HSTS, alt-svc, .onion (RFC 7686 resolution bypass).
- **Phase C implication**: our clone's HTTP surface must be a runtime-injected UA via `%s` template, not a baked literal. If we statically link libcurl + schannel, posture-aligns automatically.

## 1. Encoding — every hit decoded via XOR-0xC4

Raw `.rdata` scan for the standard HTTP header prefixes (`User-Agent:`, `Authorization:`, `Content-Type:`, `Host:`, `Accept:`, `Cookie:`, `Set-Cookie:`, `Connection:`, `Upgrade:`, `Sec-WebSocket-*`) returned **0 hits**. The same scan over XOR-0xC4-decoded `.rdata` returns dense clusters (table §3). Byte-cite: `User-Agent:` template @ `VA 0x1804020B0` raw bytes:

```
91 b7 a1 b6 e9 85 a3 a1 aa b0 fe e4 e1 b7 c9 ce
```

XOR-C4 each byte:

```
55 73 65 72 2d 41 67 65 6e 74 3a 20 25 73 0d 0a   = "User-Agent: %s\r\n"
```

Same key, same scheme across every header template in the section. Consistent with Fork F07's "`.rdata` 24.6% 0xC4 bytes, 5,057 XOR-C4 ASCII strings" finding.

## 2. User-Agent — what Potassium ships (nothing)

Decoded hits:

| VA | String | Interpretation |
|---|---|---|
| `0x1804020B0` | `"User-Agent: %s\r\n"` | libcurl full header template with `%s` substitution |
| `0x18047F8E0` | `"User-Agent: "` | ixwebsocket raw prefix (used in WebSocket upgrade handshake) |
| `0x18047F8C8` | `"User-Agent"` | header-name constant (used when deduplicating custom UA set via libcurl opt) |

**No fingerprintable UA literal is embedded.** Hunt for:

- `"Mozilla"` — 0 hits (raw or XOR-C4)
- `"Chrome"` — 0 hits
- `"Edge/"` — 0 hits
- `"Safari"` — 0 hits
- `"libcurl/"` with version suffix — 0 hits
- `"libcurl-agent/"` — 0 hits
- `"Firefox"` — 0 hits
- `"WebKit"` — 0 hits

`"ixwebsocket/"` (no version) @ `0x18047FE98`. This is a format fragment, not a bakedon UA; ixwebsocket emits `User-Agent: ixwebsocket/<ver>` at runtime with the version number set via preprocessor define.

**Posture angle:** Potassium's at-rest footprint reveals it speaks HTTP, but **does not reveal what it says it is.** Any runtime UA is set from `.data` (writable) or from a Luau-callable primitive. Grep-based YARA signatures keyed on UA literals will miss this binary.

## 3. Header template arsenal — full dump (decoded, byte-cited VAs)

All VAs below are inside the XOR-C4 encoding; decoded contents shown.

### 3a. libcurl core HTTP template block (`0x180402A00 — 0x180403100`)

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
| `0x180402F20` | `" HTTP/%s\r\n%s%s%s%s%s%s%s%s%s%s%s%s"` (**12-slot request-line composer** — Potassium's HTTP request formatter) |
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

### 3b. Authorization templates (`0x180401050 — 0x1804010B0`)

| VA | Decoded |
|---|---|
| `0x180401064` | `"Digest"` |
| `0x18040106C` | `"Proxy-"` |
| `0x180401078` | `"%sAuthorization: Digest %s\r\n"` |
| `0x180402628` | `"%sAuthorization: Basic %s\r\n"` |
| `0x180402648` | `"Authorization: Bearer %s\r\n"` |
| `0x180402858` | `"Basic "` (Basic scheme prefix) |
| `0x180402880` | `"Bearer "` (Bearer scheme prefix) |

### 3c. ixwebsocket WebSocket opening handshake (`0x180480130 — 0x1804802A0`)

This is the WS upgrade request template used by ixwebsocket. Byte-cited block:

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

### 3d. ixwebsocket Content-* + MIME cluster (`0x18047F880 — 0x18047FA00`)

| VA | Decoded |
|---|---|
| `0x18047F880` | `"Content-Length"` |
| `0x18047F890` | `"gzip"` |
| `0x18047F898` | `"SYSTEM"` (likely env var name) |
| `0x18047F8A0` | `"https"` (scheme const) |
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
| `0x18047F924` | `"HEAD"` (HTTP verb) |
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

ixwebsocket includes a MIME-sniff / extension-to-content-type helper (file-serving mode). Not necessarily reached from Potassium code, but present in the binary.

### 3e. HTTP/2 + HTTP/3 (QUIC) support

Decoded strings confirming nghttp2 + nghttp3-style error paths:

| VA | Decoded |
|---|---|
| `0x1803FC678` | `"Stream error in the HTTP/2 framing layer"` |
| `0x1803FC708` | `"HTTP/3 error"` |
| `0x1803FFDE8` | `"using HTTP/3"` |
| `0x1803FFDEE` | `"HTTP/3"` |
| `0x1803FFDFE` | `"HTTP/2"` |
| `0x180403018` | `"HTTP/1.0 connection set to keep alive"` |
| `0x1804030B8` | `"HTTP/1.1 proxy connection set close"` |

Static link therefore pulls in a full libcurl build with HTTP/2 + HTTP/3 enabled. Phase C note: building CorvusExec with the same libcurl recipe is the posture-match move.

### 3f. HSTS + alt-svc + cookie cache file banners

| VA | Decoded first-line |
|---|---|
| `0x1803FE400` | `"# Netscape HTTP Cookie File\n# https://curl.se/docs/http-cookies.html\n# This file was generated by libcurl! Edit at your own risk.\n"` |
| `0x180401150` | `"# Your alt-svc cache. https://curl.se/docs/alt-svc.html\n# This file was generated by libcurl! Edit at your own risk.\n"` |
| `0x1804012F0` | `"# Your HSTS cache. https://curl.se/docs/hsts.html\n# This file was generated by libcurl! Edit at your own risk.\n"` |

These three banners prove libcurl's cookie, HSTS, and alt-svc persistence are enabled. If Potassium writes those files to disk, their path is runtime-set (no path literal found in `.rdata`).

### 3g. TLS stack (schannel)

16 schannel banners decoded (sample):

- `"schannel"` @ `0x180404D78`
- `"schannel: TLS 1.3 not supported on Windows prior to 11"` @ `0x180404D88`
- `"schannel: AcquireCredentialsHandle failed: %s"` @ `0x1804052F0`
- `"schannel: renegotiating SSL/TLS connection"` @ `0x180405968`
- `"schannel: this version of Windows is too old to support certificate verification via CA bundle file."` @ `0x1804053A0`

**schannel** is Windows' native TLS stack. Posture choice: Potassium uses OS TLS rather than statically linking OpenSSL/BoringSSL for its HTTPS transport (BoringSSL symbols from Fork E are from a different subsystem, most likely ix / WebSocket TLS or nlohmann dependency chain — not the primary HTTP transport).

## 4. HTTP methods

Decoded:

- `"GET "` @ `0x1804028BA`, `0x180480134`
- `"POST "` — not found as standalone; present in dynamic request-line composer via `%s` at `0x180402F20`
- `"PUT "` @ unmatched (`0x1804062D3` decoded to "OUTPUT MARKING", likely false positive from word "PUT" inside OUTPUT)
- `"HEAD"` @ `0x18047F924`
- `"DELETE "` — not found in .rdata (likely assembled at runtime via %s request line)
- `"PATCH "` — not found in .rdata

## 5. What is NOT present

- No `"Mozilla/"`, `"Chrome/"`, `"Safari/"`, `"Edge/"`, `"Firefox"`, `"WebKit"`, `"MSIE"`, `"Trident"` under either encoding
- No `"libcurl/<version>"` baked UA
- No `"Potassium"` / `"potassium"` / `"POTASSIUM"` brand
- No Discord webhook domain
- No `"roblox.com"`, `"rbxcdn"`, `"robloxlabs"`, `"robloxusercontent"`
- No hardcoded API endpoint (no `"api.gradient"`, `"api.potassium"`, `"getpotassium"`, etc.)
- No `"X-API-Key"`, `"X-Auth-Token"`, `"X-Requested-With"`
- No hard-coded bearer / basic auth token value

## 6. `.onion` support

Byte-cited:

- `"Not resolving .onion address (RFC 7686)"` @ `0x180402238`
- `".onion"` @ `0x180402224`
- `".onion."` @ `0x180402230`

libcurl ships with RFC 7686 .onion-aware resolver that refuses to resolve `.onion` via DNS (prevents DNS leaks to clearnet DNS). Potassium inherits this. Operationally neutral — the string's presence is a libcurl-build posture tell, not a Tor integration claim.

## 7. 127.0.0.1 / localhost hits (likely libcurl unit-test fixtures)

- `"localhost"` @ `0x1803FE190`
- `"localhost%s"` @ `0x180400030`
- `"127.0.0.1"` @ `0x18047F830`
- `"127.0.0.1/"` @ `0x180409B90`

All libcurl-internal (hostname classification, redirect-to-localhost guard logic).

## 8. Phase C implications

1. **UA injection path = `.data` + runtime `%s`**. CorvusExec clone should NOT bake a UA into `.rdata` as a literal. Use `libcurl's CURLOPT_USERAGENT` set at startup from a decrypted `.data` slot (or from script input), so YARA grep over `.rdata` finds only `"User-Agent: %s\r\n"` — generic libcurl fingerprint.
2. **Full libcurl + HTTP/2 + HTTP/3 + ixwebsocket + schannel build**. For posture match, statically link the same recipe (vcpkg: `curl[http2,http3,schannel]`, `ixwebsocket`). Avoid OpenSSL for the main transport — schannel is Potassium's choice.
3. **No endpoint strings in `.rdata`**. Hostnames / API paths must be assembled at runtime or decrypted from `.data`. Do not ship hardcoded C-strings.
4. **XOR-C4 covers HTTP templates too**. This is consistent with F07/F16 ("entire `.rdata` XOR-C4'd") + confirms the post-link pass must include the libcurl string table region (not just IMPORT names / LoadConfig / TLS / Debug dir / UNWIND_INFO bytes).
5. **No HTTP-related giveaways for YARA.** Potassium's at-rest HTTP footprint is indistinguishable from a bulk libcurl+ixwebsocket+schannel consumer. This is the posture target for CorvusExec too.

## 9. Scope not covered (other forks)

- Which `.text` function calls each decoded template → Fork F13 (xref map) + Fork F19 (API fingerprint)
- Whether any of these templates are called from the cb-install path → Fork F10 / F21 disambiguation (red-flag: libcurl FTP state machine overlap)
- Full binary-wide string inventory (not just HTTP) → Fork E (strings+data)
- Luau exposure of HTTP primitives (HttpGet, WebSocket UNC fns) → Fork F14 (UNC vocabulary) — says 85 UNC strings absent, dispatch is hashed
- Byte-level decryption routine for `.rdata` at runtime → Fork F11 (no visible `xor al, 0xC4` loop; resolver lives outside `.text`)

## 10. Status

DONE. Report + scratchpad decoded `.rdata` dump live at:
- `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F43-http-headers.md` (this file)
- `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F43-http-headers-STATUS.md` (→ COMPLETE)
- `C:\Users\dasti\AppData\Local\Temp\...\scratchpad\f43_rdata_xorC4.bin` (993,280 B decoded buffer for follow-up grep)

No commits.
