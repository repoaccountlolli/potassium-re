# F78 — GetModuleHandleA 3273 FF25 anomaly

STATUS: **DONE**

Verdict: thunk cluster, NOT inline per-function.

- 3273 confirmed byte-exact (F19 claim verified by raw scan)
- All 3273 are 7-byte REX.W form `48 FF 25 disp32` — single canonical shape
- Full thunk: `33 c9 48 ff 25 rel32 cc*7` (11 insn + 5 pad = 16-byte stride)
- Clustered in 7 x 64KB regions (75% in two), largest contiguous run 263 thunks
- 97.7% of adjacent-thunk gaps are exactly 0x10 — packed table layout
- Each has unique disp32 → same IAT slot `0x1803EB3B0`
- Zero inbound xrefs in readable .text — callers via Enigma-unreachable indirect dispatch

Classification: MSVC LTCG byproduct from static linking libcurl+mbedTLS+nlohmann+ixWebSocket+CryptoPP, each with own thunks not cross-TU-deduped.

Phase C implication: **don't reproduce** confirmed. Impossible via normal build, not required for invisibility, high effort for zero YARA benefit. Use `__ImageBase` symbol with XOR-C4'd .rdata pointer instead.

Final: `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F78-ghmoda-anomaly.md`
