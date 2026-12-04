# F74 mutex/atomic/CS — STATUS

DONE 2026-11-29. Deliverable: `2026-11-29-F74-mutex.md`.

Headlines:
- 4 CS APIs imported (Enter/Leave/Initialize/Delete) — standard C-style set
- 0 Interlocked* imports — all atomics inlined via `lock` prefix
- 0 SRWLock, 0 std::mutex RTTI
- Lock-prefix census: 2× lock cmpxchg qword, 1× lock xadd qword, 11× lock cmpxchg dword, 300+× lock inc/dec qword, >>300× lock xadd dword
- Ref-count hub = FUN_1803d06d0 (15 sites)
- 3 WaitFor* imports (likely SingleObject + SingleObjectEx + MultipleObjects)

Phase C: use CS + inline std::atomic, no Interlocked* imports, no SRWLock, no exposed std::mutex RTTI.
