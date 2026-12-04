# F45 — DNS + proxy references STATUS

**DONE** 2026-11-29 → 2026-11-30 — fork F45
**Scope**: gethostbyname/getaddrinfo callsites, HTTP_PROXY/HTTPS_PROXY env vars, WPAD detection
**Binary**: Potassium.dll (10,548,736 B, SHA256 e3a3338...)
**Method**: REA open, read_bytes + search_bytes; XOR-0xC4 decode for .rdata strings
**Deliverable**: `2026-11-29-F45-dns-proxy.md` (≤300 lines; shipped)

Headline byte-cited results:
- `gethostbyname` XOR-C4: **0 hits** (legacy BSD DNS not used)
- `getaddrinfo` XOR-C4: 2 hits in libcurl error strings (0x1803fe4b8, 0x1804daa4a; bytes read back)
- `HTTP_PROXY` / `HTTPS_PROXY` XOR-C4: **0 hits**
- `NO_PROXY` XOR-C4: 1 hit @ 0x180400060 (bytes read back, `.netrc` adjacent)
- `WPAD`/`wpad`: **0 hits** (no autodetect)
- `PROXY %s %s %s %s` @ 0x18040a180 → **HAProxy PROXY protocol v1** client-side emission
- c-ares absent (1 coincidental `key_shares_ext` hit)
- Stack = libcurl (static) + mbedTLS 3.6.2 (static), thread-resolver `getaddrinfo` lane

Open thread: byte-read confirm of socks4/socks4a adjacency at 0x1803fff78 (REA auto-closed before final read).

One-shot per fork-boilerplate. Reporting once and stopping.
