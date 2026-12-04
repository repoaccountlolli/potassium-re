# F52 PEB/TEB gs: scan — STATUS

**DONE 2026-11-29.** Final deliverable: `2026-11-29-F52-peb-teb.md`.

Counts: **36 PEB hits (gs:[0x60]) / 14 procs** + **17 TEB hits (gs:[0x30]) / 11 procs** = **53 total gs: loads**, all in `.text`.

Key findings:
- Uniform PEB-walk pattern `gs:[0x60] → +0x18 (Ldr) → +0x10 (InLoadOrderModuleList.Flink)` across every PEB hit
- Inline GetCurrentProcessId via `gs:[0x30]+0x40` (TEB.ClientId)
- `__security_init_cookie` at 0x1803d65ed reads TEB.StackBase — **/GS ON reconfirmed (Phase C keep /GS)**
- ProcessParameters+0x10 overwrite flagged (CurrentDirectory spoof candidate)
- 18/22 unique procs clustered in VA band 0x180219890…0x1802c760a — single "module walker" subsystem
