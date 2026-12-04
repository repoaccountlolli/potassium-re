# F72 — alloc call sites — STATUS

**DONE 2026-11-29.**

Deliverable: `2026-11-29-F72-alloc.md` (full byte-cited report).

Headline: Potassium's dynamic allocator = **pure UCRT** (`malloc`/`calloc`/`realloc`/`_aligned_malloc`/`_aligned_free`/`free`). Zero HeapAlloc, zero VirtualAlloc, zero mangled `operator new`/`delete`. Six IAT slots clustered in a 48-byte block `[0x1803EBB98..0x1803EBBC8]`. All six API names XOR-0xC4-encoded in hint/name table.

**821 direct FF 15/25 call sites** in readable `.text` (lower bound; indirect via vtable/fn-pointer tables not counted). Breakdown: free 478, calloc 178, malloc 158, realloc 4, _aligned_malloc 2, _aligned_free 1.

Size profile: many small (16-208B) + a few heavyweight (~64KB, ~155KB) via raw malloc, no VirtualAlloc-backed spans.

`operator new` inlined @ `FUN_180095540`: for size ≥ 4096 calls `malloc(size+0x27)` and aligns 32-byte; fast-fail via `int 0x29`; throw via `FUN_180092890`.

Phase-C rules in §7 of the deliverable.
