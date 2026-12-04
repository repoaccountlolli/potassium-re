---
date: 2026-11-29
scope: F222 host L capture chain post-cb-install
status: IN_PROGRESS
---

Walking:
1. cb.preresume install site @ raw 0x3417D0 (VA 0x1803423D0) — `mov [rdi+0x6F8], rax`
2. Trace what loads RAX (preresume handler fn ptr)
3. Decompile handler body
4. Trace L (RCX arg) → storage (TLS / global / struct field)
5. Check userthread install @ raw 0x34B6DF (VA 0x18034C2DF) — `mov [rdi+0x6B8], rax`
6. Byte-cite every write-site to captured-L
