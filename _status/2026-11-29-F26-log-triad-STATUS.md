# F26 log triad — STATUS

**DONE** 2026-11-29

Deliverable: `2026-11-29-F26-log-triad.md`

TL;DR: log triad = mbedtls_debug_print_{msg,ret,buf}; "TLS CB" 0x1803b3260 = ssl_tls12_parse_new_session_ticket (mbedTLS 3.6.2). Not Potassium's own log — it's statically-linked mbedTLS debug plumbing. F13's "TLS CB" label was misleading (Transport Layer Security, not Thread Local Storage).

Phase C: nothing to clone — static mbedTLS link reproduces these naturally.

F13's "TLS CB root" label **corrected** to mbedTLS handshake parser.
