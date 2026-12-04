---
fork: F62
scope: .data initialized non-zero 32B regions
status: DONE
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
section: .data 0x1804DE000..0x1804F90E8 (raw 0xBA00, vsize 0x1B0E8, bss tail 0xF6E8)
deliverable: 2026-11-29-F62-data-init.md (12 runs cataloged + Phase-C implications)
---

DONE.

Headline:
- 93.68% of .data on-disk raw is non-zero (1,394 / 1,488 32B windows).
- 12 contiguous non-zero runs. Largest = 39,040 B Caesar-5 RTTI name table @ 0x1804E0000.
- `__security_cookie` @ 0x1804DECC0 on-disk = `0x2B992DDFA232` (standard MSVC /GS compile-time seed). Corrects plan §2 "SecurityCookie=0, /GS-" — **Potassium keeps /GS ON**.
- Run 5 (1,856 B) = libpng/Drawing RGBA palette + "XXXX PNG chunk not known" PLAIN ASCII (not XOR-C4'd — confirms F07: XOR-C4 scheme is .rdata-ONLY).
- Run 11 (39,040 B) = ~1,300 Caesar-5 RTTI type_info names (CryptoPP + Luau + nlohmann + libpng + mbedTLS + ix).
- No direct http://, ftp://, WebSocket strings — Potassium does not announce its network vocabulary in .data.

Phase C: keep /GS, don't strip SecurityCookie, skip libpng/Drawing in minimal runtime, flag-tag records (0x07/0x0F) are standard C++ static-init.
