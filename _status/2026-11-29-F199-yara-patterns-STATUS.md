---
status: done
started: 2026-11-29
finished: 2026-11-29
fork: F199
scope: YARA-visible byte-pattern scan of Potassium.dll
report: 2026-11-29-F199-yara-patterns.md
---

# F199 — YARA pattern scan STATUS

Done. Binary scanned: `C:/Users/dasti/Downloads/CorvusExec/OpXOyuApWKTlFzrV/bin/Potassium.dll` (10,548,736 B). 180+ patterns tested across 4 encodings (plain, XOR-0xC4, UTF-16LE, UTF-16LE+XOR-0xC4). Report in sibling `2026-11-29-F199-yara-patterns.md`.

**Headline:** every Luau C-API identifier, every sUNC verb, every Roblox/Byfron/Hyperion/competitor name, every `OP_*` opcode string, every direct-syscall-stub shape = **0 hits across all 4 encodings**. Only measurable present signals: 36 PEB walks (`gs:[0x60]`), 5+53 FNV-1a constants, 6 `WebSocket` strings (ixws protocol tokens, not sUNC), standard IAT `FF 25` thunks. Phase C recipe implications: hashed UNC dispatch, zero `0F 05` stubs in our `.text`, post-link XOR-0xC4 pass over full `.rdata`.
