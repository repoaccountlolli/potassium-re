# F34 UNC C-function bodies — STATUS

COMPLETE.

- Full report: `2026-11-29-F34-unc-cfunc-bodies.md`
- Sidecar TSV: `2026-11-29-F34-candidates.tsv`

Headline:
- **54 high-confidence lua_CFunction candidates** found by L-capture prologue + int-return epilogue + call-in-body
- nresults distribution: 32× return 0, 19× return 1, 3× return 2
- **0/54 make direct IAT calls** — all route via indirect dispatch (confirms Fork F14+F15 hashed-UNC finding)
- Cluster 0x180118640-6B0 is NOT UNC (Luau-internal utilities + C++ ctor)
- Luau stdlib string table @ 0x18047F598 adjacent to HTTP lib strings @ 0x18047F700 (libcurl+mbedTLS+ixwebsocket static-linked)

REA binary closed. No commits (RE note only).
