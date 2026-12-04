COMPLETE 2026-11-29

- mbedTLS 3.6.2 (vcpkg buildtree hash bd2f1f8c2f) confirmed by 9 path leaks
- IXWebSocket 11.4.6 on ssl/mbedtls backend, windows platform
- 170 TLS cipher suite names (165 TLS1.2 + 5 TLS1.3), all XOR-C4 in .rdata
- 20 named curves (secp*, brainpool*, x25519, ffdhe*)
- 13 signature algorithms (RSA PKCS1/PSS, ECDSA, Ed25519, Ed448)
- Full symmetric cipher dictionary (AES/CAMELLIA/ARIA/CHACHA20/DES)
- PSA crypto API compiled in (mbedTLS 3.6.2 PSA path)
- All byte-cited this session, XOR-C4 decode verified
