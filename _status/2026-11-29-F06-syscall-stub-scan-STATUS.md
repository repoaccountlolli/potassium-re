# F06 — syscall stub scan — STATUS

**DONE.** See `2026-11-29-F06-syscall-stub-scan.md` for the full report.

TL;DR: 0 real syscall stubs in Potassium.dll.
- `.text` `0F 05`: 8 hits, all incidental (6× rel32/imm32 operands with value `0x0000050F`, 1× byte switch table at 0x1803210eb, 1× misaligned straddle across `je short` + `add eax, imm32`).
- `.text` `4C 8B D1 B8`: 1 hit at 0x1801a38f8 — continues with `0F B6` (movzx), not `0F 05` (syscall). Coincidental prologue shape, not a real stub.
- `.rdata` `0F 05`: 3 hits, all in non-executable data.
- `.data` `0F 05`: 0 hits.

Posture claim "0 syscall stubs in Potassium.dll" CONFIRMED byte-cited.
