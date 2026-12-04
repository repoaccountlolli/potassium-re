---
fork: F25
target: FUN_180365890 (SSE XOR-decrypt candidate)
status: COMPLETE
verdict: NEGATIVE — not XOR-C4 decryptor; is memxor3() from mbedTLS CBC/CTR modes
---

DONE 2026-11-29. FUN_180365890 is a 3-operand `memxor3(dst, src_a, src_b, len)` primitive used by AES-CTR/CBC/CFB cipher modes, not the XOR-0xC4 `.rdata` decryptor. 19 callers, tight cluster `0x180399xxx` = mbedTLS v3.6.2 crypto module (static-linked per F07 vcpkg path). Full report: `2026-11-29-F25-sse-xor-decrypt.md`.
