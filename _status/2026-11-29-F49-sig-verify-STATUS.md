# F49 STATUS — sig verify (RSA/ECDSA)

COMPLETE.

Final deliverable: `2026-11-29-F49-sig-verify.md`

Key findings:
- Sig-verify backend = mbedTLS `pk_verify` family (strings at 0x18042a9a0, 0x18042e880 XOR-0xC4 decoded).
- CryptoPP NOT used for sig-verify — only generic primitives (BERDecodeErr, InvalidCiphertext, InvalidKeyLength, SelfTestFailure) present as Caesar+5 RTTI classes.
- ECDSA dominant algorithm (42+ XOR-C4 hits + full OID family 1.2.840.10045.4.3.* at 0x18041bbc0 + SChannel CALG_ECDSA at 0x180404d50).
- No standalone embedded RSA public-key moduli at rest (standard DER SPKI patterns 0 hits under both plain and XOR-C4).
- No xrefs from .text to mbedTLS strings — they are `__FUNCTION__` captures in DEBUG_MSG remnants; actual callsites compiled without string refs.
- SHA-256 K[] constant table present 3× in .rdata (XOR-C4 encoded), consistent with 3 statically-linked crypto libs each shipping its own copy.

Phase C implication: clone target does NOT need bespoke RSA/ECDSA verifier, CryptoPP sig-verify integration, or pinned RSA public keys at rest. Minimum-viable Phase C (hello-world F9 print) needs no TLS stack at all.
