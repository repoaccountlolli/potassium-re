# F43 — HTTP headers + User-Agent — STATUS

COMPLETE 2026-11-29 (fork F43)

**Output:** `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F43-http-headers.md`

**Headline:**
- `.rdata` holds ZERO plaintext HTTP tokens — all XOR-0xC4 encoded (confirms F07/F16).
- HTTP stack = libcurl (with HTTP/2 + HTTP/3) + ixwebsocket + schannel (Windows native TLS). No OpenSSL / BoringSSL for primary transport.
- **ZERO baked User-Agent literal.** Template `"User-Agent: %s\r\n"` @ VA `0x1804020B0` only. Potassium injects UA at runtime, not from `.rdata`.
- **ZERO brand strings** — no `Potassium` / `potassium` / `POTASSIUM` under any encoding.
- **ZERO hardcoded backend hosts** — no Discord webhook, no API endpoint, no auth server.
- Full header arsenal: libcurl core + ixwebsocket WS upgrade (RFC 6455 `Sec-WebSocket-Version: 13`) + MIME sniff table + HSTS/alt-svc/cookie cache file banners.
- `.onion` RFC 7686 resolver blocker present (libcurl default build).
- Phase C take: ship UA as runtime `%s` + statically link same libcurl+ixws+schannel recipe → YARA sees only generic libcurl fingerprint, not Potassium.
