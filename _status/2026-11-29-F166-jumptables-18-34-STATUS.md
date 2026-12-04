---
scope: F166 jump tables 18-34 enumeration + dispatcher trace
status: COMPLETE
date: 2026-11-29
---

**F166 done.**

Covered: 17 tables (ranks 18-34). For each: table VA, raw offset, entry count, spread, first-8 entry bytes + decoded target VAs, 32B pre-table context (prior proc epilogue), `.pdata` containing-proc lookup for first target.

Key:
- Only 1 table (R31 → `0x180312915`) has target in Enigma-hidden region (no `.pdata` entry)
- 3 tables are default-saturated (R28/R29/R31), **not FPs** — genuine MSVC emission
- **R20 + R34 confirm `/GS` is ON** at rest (cookied epilogues `xor rcx,rsp ; call __security_check_cookie` in pre-table context). Plan §2 "SecurityCookie=0" row should be retracted.
- 0 dispatcher `lea` instructions recoverable at rest for any 18-34 table (consistent w/ F17).

Deliverable: `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F166-jumptables-18-34.md`.

Binary closed.
