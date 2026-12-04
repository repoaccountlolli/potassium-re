# F70 — ctor chain STATUS

STARTED 2026-11-29
DONE 2026-11-30

Result: **zero static ctor entries**. Two `_initterm`-shape callers in `__scrt_common_main_seh` (FUN_1803d75d0, FUN_1803d7620), both with start == end (0x1804a0f60 and 0x1804a0f70). Fork B's "_initterm stub" claim corrected — Fork B's addr landed in an IAT thunk table, real _initterm bodies are full 66-byte loops over empty arrays.

Phase-C: don't emit `.CRT$XCU` entries. If we link libs with global ctors, wrap them in manual init called from DllMain-worker BEFORE any first use.
