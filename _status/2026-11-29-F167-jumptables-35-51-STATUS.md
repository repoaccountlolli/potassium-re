---
fork: F167
scope: jump tables ranks 35-51 (completes F165+F166)
status: COMPLETE
binary: Potassium.dll (SHA256 e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233)
---

# F167 — STATUS: COMPLETE

- Scanner reproduced F17's 51-raw / 39-real / 12-FP split exactly.
- Ranks 35-39 byte-cited: all 5 have `.pdata`-registered bodies, tiny N=6-7 each, R38+R39 are descending micro-dispatch (mbedTLS-errno / Luau-TValue-tag candidates).
- Ranks 40-51 = 12 FPs, all begin with MSVC `C3 0F 1F 00` tail or jne/call rel32 tail bytes. Dropped at `spread >= 0x40000` filter.
- Full 51-table library-attribution attempt tabulated with explicit "not byte-provable at rest" caveat.
- Phase C implications: preserve switch statements, keep `/GS` ON, accept table-density posture gap.
- No commits. No live arm. Binary not persistently opened.

Deliverables:
- `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F167-jumptables-35-51.md`
- `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F167-jumptables-35-51-STATUS.md` (this file)
- `scratchpad/f167_scan.py` (parent's scratchpad, reproducible)
