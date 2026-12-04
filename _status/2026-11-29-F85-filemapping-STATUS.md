# F85 STATUS — filemapping / shared memory

**COMPLETE.**

Deliverable: `2026-11-29-F85-filemapping.md`.

Headline: **Potassium does NOT use shared memory.** Zero `CreateFileMapping*` / `MapViewOfFile*` / `Nt*Section` / `Zw*Section` / `Open*Mapping*` hits in plain ASCII, XOR-C4 decoded ASCII, or FNV-1a 32-bit hash (seed `0x811C9DC5`, prime `0x01000193`) forms.

Only sync primitives present: `CreateEventW` (XOR-C4 @ file off 0x4D9E78) + `WaitForSingleObjectEx` (XOR-C4 @ file off 0x4DC4EE) — intra-process worker-thread wake, not IPC.

Loader↔runtime IPC = direct post-manual-map writes (F11 handshake).
UI↔runtime IPC = network loopback (ix WebSocket / libcurl), scope of another fork.

Phase C: clone matches by not importing any file-mapping API.
