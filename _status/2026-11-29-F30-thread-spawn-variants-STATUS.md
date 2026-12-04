# F30 thread spawn variants STATUS

STARTED 2026-11-29
FINISHED 2026-11-30 (REA session carried across compaction + two reconnects)

Scope: enumerate 11 `_beginthreadex` call sites, catalog each with containing proc + thread entry fn + arg struct size + inferred shape.

DONE. Deliverable: `2026-11-29-F30-thread-spawn-variants.md`.

Highlights:
- 11 direct `ff 15 [_beginthreadex]` sites, all byte-cited.
- 10 of 11 thread entry bodies read; entry 8 (`0x180285ce0`) body unread (REA timeout) — VA corrected from fork's pre-compaction `0x18028dce0` via re-decoded lea at call site `0x18027e655`.
- Generic `spawn(entry, arg)` helper `FUN_180334500` full 61-byte disasm.
- Three structural families (A lightweight dispatcher / B owner-struct worker / C vtable callback / D generic helper).
- No `CreateThread` direct call; no WinThreadpool; no `CreateRemoteThread` — `_beginthreadex` is the sole threading IAT symbol.

Binary closed. No commits.
