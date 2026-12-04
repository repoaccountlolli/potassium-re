# F84 — Handle-ops STATUS

**DONE** 2026-11-30 (worker fork, Opus 4.7, single-shot)

Deliverable: `2026-11-29-F84-handles.md`

TL;DR: `DuplicateHandle` NOT imported. `GetCurrentThread` NOT imported. Potassium uses `*Id` variants only. `CloseHandle` 35 FF15 + 2 FF25 (busiest). `GetCurrentProcess` only 1 call. `__security_init_cookie` identified at `FUN_1803D74E0` via ProcessId+ThreadId pair. Hygienic pattern: zero-slot after CloseHandle in `FUN_180334550` (adjacent to F18's thread-spawn helper). Phase C: match this posture. Keep /GS on (confirms F13).
