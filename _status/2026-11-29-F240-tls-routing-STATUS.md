STATUS: COMPLETE
Finished: 2026-11-30
Deliverable: 2026-11-29-F240-tls-routing.md

Headline:
- schannel = libcurl backend (85 schannel.c strings 0x180403f78..0x18040b4b0)
- mbedTLS 3.6.2 = ixwebsocket 11.4.6 backend (banner @ 0x18047f090, 87 mbedtls_* fns)
- Single pinned cert @ 0x1804851b1 (968B PEM / 675B DER) = Google Trust Services WE1 intermediate
- Serial 7FF31977972C224A76155D13B6D685E3, valid 2023-12-13..2029-02-20
- No general CA bundle; one intermediate pin only
- TLS 1.3 + 1.2 both supported; full ECDHE-RSA + ECDHE-ECDSA cipher suite set in mbedTLS build
- ALPN+h2 on both stacks
- All URL strings (api/files/telemetry.potassium.pro) live in Potassium.exe or inner mapper, not in Potassium.dll at rest
- Phase C CorvusExec recipe: use mbedTLS if any TLS needed, single pinned intermediate, no CA bundle
