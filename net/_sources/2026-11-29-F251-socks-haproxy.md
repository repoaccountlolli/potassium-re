---
date: 2026-11-29
scope: F251 — SOCKS + HAProxy PROXY v1 client walk
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
status: DONE (one caveat — xrefs on `PROXY %s %s %s %i %i\r\n` format at `0x18040a1b0` timed out at 1800s; endpoint attribution cannot be byte-pinned without that)
---

# F251 — SOCKS / HAProxy PROXY v1 client walk

Opened `Potassium.dll` read-only. Decoded XOR-0xC4 pool around F45's two anchors. All strings below byte-cited this session (raw bytes XOR 0xC4 to plain ASCII).

## (a) Full SOCKS vocabulary — 5 schemes present

| VA (XOR-C4'd pool) | 8-byte slot bytes (XOR 0xC4 → ASCII) | Plaintext |
|---|---|---|
| `0x1803fff68` | `b7 ab a7 af b7 f1 ac c4` → `73 6f 63 6b 73 35 68 00` | `socks5h\0` |
| `0x1803fff70` | `b7 ab a7 af b7 f1 c4 c4` → `73 6f 63 6b 73 35 00 00` | `socks5\0\0` |
| `0x1803fff78` | `b7 ab a7 af b7 f0 a5 c4` → `73 6f 63 6b 73 34 61 00` | `socks4a\0` |
| `0x1803fff80` | `b7 ab a7 af b7 f0 c4 c4` → `73 6f 63 6b 73 34 00 00` | `socks4\0\0` |
| `0x1803fff88` | `b7 ab a7 af b7 c4 c4 c4` → `73 6f 63 6b 73 00 00 00` | `socks\0\0\0` |

**Correction to F45**: SOCKS5 + SOCKS5h **ARE** present (F45 was a partial read). Full canonical libcurl proxy-scheme vocabulary, 8-byte stride, matches libcurl's `proxyschemes[]` layout in `lib/url.c`.

Adjacent error templates in the same pool (XOR 0xC4):
- `Unsupported proxy scheme for '%s'`
- `Unsupported proxy syntax in '%s': %s`
- `Unsupported proxy '%s', libcurl is built without the HTTPS-proxy support.`

→ Potassium's libcurl **lacks HTTPS-proxy TLS support** (HTTPS-over-proxy tunnel-of-tunnel) but supports CONNECT-method tunneling via plain HTTP proxies (see HTTP-CONNECT below).

## (b) HAProxy PROXY v1 client surface @ `0x18040a180..0x18040a1cc`

Raw XOR-C4 bytes → plaintext:

| VA | Plaintext | Purpose |
|---|---|---|
| `0x18040a188` | `HAPROXY\0` | scheme name (data-ref'd from `.data:0x1804de8c0` — scheme table slot) |
| `0x18040a190` | `PROXY UNKNOWN\r\n\0` | fallback line when real IP unknown |
| `0x18040a1a0` | `TCP4\0\0\0\0` | IPv4 proto token |
| `0x18040a1a8` | `TCP6\0\0\0\0` | IPv6 proto token |
| `0x18040a1b0` | `PROXY %s %s %s %i %i\r\n\0\0` | format: `<proto> <src_ip> <dst_ip> <src_port> <dst_port>` (libcurl `Curl_haproxy_send()`) |
| `0x18040a1c8` | `HTTP-CONNECT\0\0\0` | CONNECT-method tunnel scheme |
| `0x18040a1d8` | `connect+handshake %s: %dms, 1st data: %dms` | happy-eyeballs timing log |
| `0x18040a208` | `deferred handshake %s: %dms` | happy-eyeballs late-handshake log |
| `0x18040a228` | `all previous attempts failed, starting %s` | happy-eyeballs fallback |
| `0x18040a258` | `hard timeout of %dms reached, starting %s` | happy-eyeballs deadline fire |

These are libcurl's **Happy Eyeballs v2 (RFC 8305)** multi-stream connector strings. Potassium ships libcurl with:
- Happy Eyeballs on (IPv4+IPv6 racing with 250ms stagger per libcurl default)
- HAPROXY PROXY protocol v1 emitter
- HTTP-CONNECT method proxy tunneling
- NO HTTPS-proxy TLS wrap

## (c) HAProxy xref status

- `0x18040a188` (HAPROXY scheme name) → referenced from `.data:0x1804de8c0` only (a data-table slot, likely `proxy_schemes[]` entry `{name="HAPROXY", enum=CURLPROXY_HAPROXY}`).
- `0x18040a1b0` (`PROXY %s %s %s %i %i\r\n`) xref — **REA tool timed out at 1800s on this address**. The procedure using the format string is almost certainly `Curl_haproxy_send()` in `lib/connect.c`, called from `connect_set_haproxy()` paths inside Curl's connect state machine. Without the completed xref trace, we cannot byte-pin **which Potassium call-site sets `CURLOPT_HAPROXYPROTOCOL=1`**.

## (d/e/f) Why & which endpoint — inference only (not byte-pinned)

The PROXY v1 **client emission** pattern + Google Trust Services WE1 CA pinning (F80/F138) + Cloud Run backend (F80) is a canonical pattern:

> Potassium's backend (`api.potassium.pro`, `files.potassium.pro`, `telemetry.potassium.pro`) sits behind their own HAProxy instance in GCP, fronting Cloud Run services. The HAProxy terminates TLS, then the client's real IP is injected into the PROXY v1 header for Cloud Run's observability/rate-limiting layer.

Alternative hypothesis: Potassium sets HAPROXY per-connection via `CURLOPT_HAPROXYPROTOCOL=1` to work through an upstream HAProxy that proxies to Cloud Run (typical "GCE VM with HAProxy + Cloud Run backend" architecture).

Either way, the real public IP must be in `src_ip` of the PROXY line. libcurl's `Curl_haproxy_send()` takes `conn->local_ip` from `Curl_getaddrinfo` on the local socket — NOT fetched from an echo-ip service. So the IP in the PROXY line is whatever the local interface shows (NAT'd private IP, usually). Which is **wrong** for a "real public IP forwarding" use case — the private IP reaches the backend, not the public one.

**→ Phase C read**: more likely Potassium's HAProxy emission is **vestigial** (default libcurl setting that stays on without serving a functional purpose) OR fires with `PROXY UNKNOWN\r\n` fallback. Without the format-string xref we cannot tell which.

## (g) TCP4 vs TCP6 selection

libcurl's `Curl_haproxy_send()` selects `TCP4` / `TCP6` from `conn->sock_accepted` family (`AF_INET` vs `AF_INET6`). Both branches present; happy-eyeballs will likely pick IPv6 first if available, IPv4 fallback. Backend therefore sees PROXY line with correct address family tag.

## (h) PROXY UNKNOWN fallback

Present at `0x18040a190`. libcurl emits this when `conn->local_ip[0] == 0` (unresolvable local address). Behind NAT without a resolvable socket addr → `PROXY UNKNOWN\r\n` instead of IPs/ports.

## Phase-C planning hooks

1. **Clone the SOCKS surface** → link libcurl with `--enable-proxy --enable-socks` (it's the default). YARA-visible: 5 scheme strings. Cover with same XOR-C4 post-link pass.
2. **Do NOT enable HTTPS-proxy** → matches Potassium's "libcurl built without the HTTPS-proxy support" error template presence. Means `./configure --without-https-proxy` or the modern equivalent `--disable-rtsp --disable-proxy-tls` (libcurl 8.x+).
3. **HAProxy PROXY v1** → leave in (default libcurl). Set `CURLOPT_HAPROXYPROTOCOL=0` explicitly in corvus_external HTTP client to avoid emitting the header (we don't own the backend, so we don't want the extra line). This matches "posture by absence" principle only if CorvusExec's backend doesn't need PROXY v1 — which it won't, since we're not fronting with HAProxy.
4. **Happy Eyeballs** → leave on (libcurl default, same as Potassium). 10+ timing strings would be a tell to make absent.
5. **No `.rdata` string surface bypass** needed — Potassium's XOR-C4 pool covers all of libcurl's internal strings (including PROXY/HAPROXY/SOCKS/.netrc/NO_PROXY). Phase-C's post-link obfuscator MUST cover the full `.rdata` libcurl string table, not just names.

## Caveats

- `0x18040a1b0` xref trace timed out at 1800s; endpoint attribution for `CURLOPT_HAPROXYPROTOCOL` set-site is **inference**, not byte-pinned. Follow-up fork could use `procedure_callers` on a smaller procedure containing the format string load.
- `PROXY UNKNOWN` vs populated-IP ratio in actual runtime use not resolvable statically; would need a live PCAP of Potassium's first connect to one of its backends.

## Evidence IDs

- `ev_32d5487778ef7c0fe565e615a243e77d182c8d3846bb0f1ea58c242c33e5815d` — initial read at `0x1803fff78`, 256B
- `ev_1bf1e65e0a536efa7245c972419f720b1a1d424a5d42c5a167bb518c11c14a3e` — initial read at `0x18040a180`, 256B
- `ev_3e7faca21adeb361c5e3cdd97cf7634922b0d07d12384885fa7360449bdd02c1` — SOCKS5 byte-search `b7 ab a7 af b7 f1`, 2 hits in `.rdata`
- `ev_406c1eeb0bbe83b9314bc474b3caa319265e4dc3b97e97453b00a85e91ab27b3` — SOCKS region read at `0x1803fff60`, 80B
- `ev_959cdda6740270fe9ada11725daa53f46681aa82737f6f32cb383d033aa188ce` — xref on `0x18040a188` → `0x1804de8c0` data table
