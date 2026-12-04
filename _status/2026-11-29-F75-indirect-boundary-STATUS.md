# F75 — indirect-dispatch boundary sites — STATUS

STARTED 2026-11-29 (fork F75)
COMPLETE 2026-11-29

Final at `2026-11-29-F75-indirect-boundary.md` (~360 lines).

Key counts (byte-pattern totals over 4.1 MB of `.text`):
- IAT thunks (FF15/FF25 → IAT dir): 6,454 (statically resolvable)
- FF15/FF25 → non-IAT (XOR-C4'd pointer in `.rdata`): 1,194
- Vtable dispatch (FF90/FF50 and variants): 4,196
- Register-indirect call (FF D0-D7): 772
- Register-indirect jmp (FF E0-E7) — mostly RVA switch dispatchers: 378
- SIB indirect (FF14/FF24): 33

Total ≈ 13,044 indirect-dispatch opcodes. The ~4,200 vtable calls + ~1,200 encrypted-pointer calls account for F13's 95.6 % unreachable mass.

Phase C implication: MSVC-natural indirect emission + `.rdata` XOR-0xC4 pass + loader-side IAT decrypt covers everything. Do NOT reproduce the 3,273-hit `GetModuleHandleA` thunk wall — distinctive fingerprint.
