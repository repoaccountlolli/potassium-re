---
date: 2026-11-29
scope: F247 GTS-WE1 CA pinning walk
status: DONE
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
anchor: F80 noted GTS-WE1 PEM near .rdata 0x180485d20 (actual VA 0x180485fb1)
final: C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F247-gts-pin.md
---

Steps:
1. [x] Read raw bytes at/near 0x180485fb1 to find PEM bounds (raw 0x4851B1 -> 0x485579, 968 B XOR-C4)
2. [x] Extract full PEM + SHA256 the DER body (675 B, SHA256 1dfc1605fbad358d8bc844f76d15203fac9ca5c1a79fd4857ffaf2864fbebf96)
3. [x] Match CN/subject against known GTS intermediates — GTS WE1 (CN=WE1, O=Google Trust Services, issuer GTS Root R4, serial 7f f3 19 77..., ECDSA P-256, ecdsa-with-SHA384, valid 2023-12-13 -> 2029-02-20)
4. [x] Classify code path — mbedTLS 3.6.2 via ixWebSocket 11.4.6's IXSocketMbedTLS; mbedtls_x509_crt_parse from in-memory PEM (error string "Cannot parse CA from memory." co-located). libcurl uses schannel + system trust, NOT this pin.
5. [x] Strict vs supplemental — STRICT. MBEDTLS_SSL_VERIFY_REQUIRED (ixws 11.4.6 default); WE1 is the only trusted root in the chain context, not a supplement.
6. [x] Authorization header template — Authorization: Bearer %s\r\n at raw 0x401848 (XOR-C4); libcurl Bearer scheme with session JWT.
7. [x] Endpoints under pin — not embedded in Potassium.dll (zero plaintext/XOR-C4/UTF-16LE hits for potassium.pro). URL set at runtime by Potassium.exe launcher via Tauri ws_* commands. Pin applies globally to every wss:// opened by ixws in this DLL.
