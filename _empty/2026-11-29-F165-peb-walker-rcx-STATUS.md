---
date: 2026-11-29
scope: F165 PEB walker full-register enumeration
status: RUNNING
---

F164 caught 36 rax-based walkers + 1 rcx walker at `0x18027f7b4`. This fork scans all 16 `mov r64, gs:[0x60]` modRM/REX variants to produce the complete catalog.

Approach:
1. Open DLL
2. search_bytes for 16 variants (rax, rcx, rdx, rbx, rbp, rsi, rdi, r8-r15 — skip rsp)
3. Dedupe against F164 known set
4. Per new site: containing-proc + FNV seed + hash + brute-resolve

Currently scanning.
