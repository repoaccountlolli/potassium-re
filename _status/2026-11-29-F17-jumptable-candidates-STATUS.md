---
scope: F17 jump table candidates
status: COMPLETE
started: 2026-11-29
finished: 2026-11-29
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
final: 2026-11-29-F17-jumptable-candidates.md
---

# F17 status — DONE

Result summary:
- `.rdata` holds 0 jump tables (whole section is XOR-0xC4 IMPORT metadata).
- `.text` holds 51 jump-table-shaped tables (threshold ≥4 table-relative entries).
- 0 dispatcher sites (`lea rip-rel`) match any table → dispatchers are Enigma-packed at rest.
- Top 3: 118-entry @ `0x1800D6C64` (spread 0x2BE), 69-entry @ `0x1800E141C`, 51-entry @ `0x180162B40`.

See `2026-11-29-F17-jumptable-candidates.md` for byte-cited full report.
