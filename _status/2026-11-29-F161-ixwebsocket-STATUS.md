STATUS: COMPLETE

F161 — IXWebSocket class walks via Caesar+5 RTTI.

- 5 polymorphic ix::* classes enumerated with full vtable VA + slot counts (7/7/6/4/6).
- Version pin: IXWebSocket **v11.4.6** (bytes at `.rdata` VA 0x18047FEA8 = `f5 f5 f4 f0 f2 f0` ^ 0xC4 = `11.4.6`).
- Backend pin: **mbedTLS only** — 0 OpenSSL / 0 AppleSSL class hits (Caesar+5-encoded TD name scan).
- Discovery: COL + CHD + BCD + vtable slot pointers are **XOR-C4 encoded at rest** across `.rdata`. TD header (vftable ptr @ 0x180435B78 shared) is plain. Decoder: `byte XOR 0xC4`.
- Full table (TD VA / COL VA / vtable VA / slot_count) in final doc.
- API-shape pin for Phase C: link v11.4.6 statically w/ mbedTLS backend, run post-link pass that Caesar-shifts class-name bodies + XOR-C4's RTTI metadata + vtable slot ptrs.
- Sibling binary observed: `Decompiler.exe` next to Potassium.dll — recommend F172 investigate it as potential launcher.
- Files: `2026-11-29-F161-ixwebsocket.md` (final, 220 lines), this STATUS.
- Binary not held open (session was shared across parallel forks; offline pefile reads used for final citations).
- No commits.
