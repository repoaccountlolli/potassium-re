---
date: 2026-11-29
scope: F251 — SOCKS + HAProxy PROXY v1 client walk
status: DONE
---

# F251 STATUS → DONE

Deliverable: `2026-11-29-F251-socks-haproxy.md`.

Headline:
- **5 SOCKS schemes present** (socks, socks4, socks4a, socks5, socks5h) — F45's "socks" singular was a partial read; corrected here.
- **HAProxy PROXY v1 client surface** at `0x18040a180..0x18040a1cc` — full emitter: TCP4, TCP6, UNKNOWN, format `PROXY %s %s %s %i %i\r\n`.
- **Happy Eyeballs v2** timing strings present (10+ log templates).
- **libcurl built WITHOUT HTTPS-proxy TLS wrap** — only plain-HTTP CONNECT tunneling.
- **HAProxy xref timed out at 1800s** — endpoint attribution for `CURLOPT_HAPROXYPROTOCOL` set-site is inference, not byte-pinned. Likely vestigial / `PROXY UNKNOWN\r\n` fallback (NAT'd private IP, not real public IP).

Phase-C recipe: link libcurl with `--enable-socks --disable-proxy-tls`, set `CURLOPT_HAPROXYPROTOCOL=0` explicitly, cover full `.rdata` libcurl string pool with XOR-C4 post-link pass.
