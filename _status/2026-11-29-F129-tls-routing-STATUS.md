---
scope: F129
topic: TLS backend routing — schannel vs mbedTLS, per transport (libcurl / ixwebsocket)
state: COMPLETE
done: 2026-11-29
---

## Result

**libcurl → schannel** (sole vtls backend; libcurl 8.x+ connection-filter API confirmed by `cf_connect()` / `ssl_cf_set_earlydata()` XOR-C4 strings)
**ixwebsocket → mbedTLS 3.6.2** (sole TLS; `IXSocketMbedTLS` class name + mbedTLS 3.6.2 version string in same `.rdata` block, vcpkg port bd2f1f8c2f)

Not a libcurl multi-SSL build — two transports, two independent backend picks.

Deliverable: `2026-11-29-F129-tls-routing.md` (10 §, byte-cited, Phase C recipe).

Evidence:
- 40 XOR-C4 `schannel:` hits (libcurl schannel.c error prefix)
- `schannel: TLS 1.3 not supported on Windows prior to 11` @ 0x403f88 XOR-C4
- `schannel: AcquireCredentialsHandle failed: %s` @ 0x4044fa XOR-C4
- `IXSocketMbedTLS` @ 0x47ee1a XOR-C4 + version `11.4.6` + `3.6.2` + `ssl/mbedtls`
- 0 hits plain+XOR-C4 for openssl/OpenSSL/BoringSSL/WolfSSL/GnuTLS/NSS/SocketOpenSSL/SocketSChannel
- 0 hits for `"mbedtls: "` (classic libcurl mbedtls-backend prefix) → libcurl mbedtls backend NOT linked
- `secur32.dll` absent in plain + XOR-C4 (per-slot XOR scheme on IMPORT desc, per Fork A F11)

Binary closed. No commits.
