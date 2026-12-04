---
date: 2026-11-29
kind: status
scope: F18 — thread spawning sites (CreateThread / _beginthreadex / NtCreateThreadEx)
status: IN PROGRESS
---

# F18 Thread spawning sites — STATUS

Started: 2026-11-29. Opening Potassium.dll (10,548,736 B) via REA. Will byte-cite every thread-spawn call site + entry routine.

Next: open_binary → locate _beginthreadex IAT slot → search_bytes for `FF 15` calls to it → walk each site's rcx preset + entry VA.
