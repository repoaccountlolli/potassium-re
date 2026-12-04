COMPLETE — F37 TValue type-tag pack/unpack sites.

Final: `2026-11-29-F37-tvalue-ops.md` (~200 lines).

21 tt writes at [rdi+0xC] across 9 procedures, 5 writes at [rdi+8] all in FUN_180357d00, 2 writes at [rax+0xC].

Tag coverage: 0 (nil), 1 (bool, 7 sites), 2 (LUD), 3 (number), 4 (string, 5 sites), 5 (table), 6 (function, 4 sites), 7 (userdata). ZERO tt=8 (thread) or tt=9 (vector) imm writes found.

Hotspot: FUN_180357d00 writes 7 different tags across BOTH +8 and +0xC — either Luau TValue dual-field setter OR non-Luau protocol serializer; needs pseudocode verify.

Cluster: FUN_18019a050..FUN_18019a6b0 = per-type push helpers (nil/string/function).

Byte-form `C6` writes: 0 hits for tag 3/4. Potassium uses `C7 /r 0C imm32` exclusively.

Gaps: register-indirect tt writes not scanned; other-reg sweeps (rbx/rsi/rbp/r8-r15) incomplete due to REA transport-budget overflow.
