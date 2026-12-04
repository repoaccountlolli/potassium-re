# F71 — EH tables (status)

STARTED 2026-11-29 fork F71.
COMPLETE 2026-11-29.

Final: `2026-11-29-F71-eh-tables.md`.

Key findings:
- 11,147 .pdata entries → 1,279 EHANDLER + 2,100 UHANDLER + 4,327 CHAININFO.
- **5 unique handler routines** after XOR-C4 decode: 2 local `.text` bodies (`__GSHandlerCheck_SEH` @ 0x1803D71D0, `__CxxFrameHandler4` @ 0x1803D73D0), 2 IAT-thunked imports (0x1803D7676→IAT 0x1803EB9A8, 0x1803D769A→IAT 0x1803EB980), 1 rare variant (0x1803D80B0).
- 520 unique FuncInfo RVAs tightly packed from `.rdata+0xB5000` ≈ 0x1804A0000.
- **16 Caesar+5 RTTI class names decoded** — confirms ix::WebSocket, Luau compiler, nlohmann/json 3.12.0, CryptoPP, plus Potassium's own UNC primitives: `decompile`, `HttpGet@MiscFuncs`, `messagebox`, `OnTeleport`, `SetGameMenuOpen`, `ForceDefaultCursor`, `Connect@WrappedWebSocket`, and a `CExplorer::Render` (in-process Explorer UI).
- **MSVC is VS2022 17.14+ → FH4 by default**; Potassium emits FH4 FuncInfo. Phase C clone inherits this, no change.
- **`/GS` IS ON** — contradicts plan §2 "`/GS-`". 585 funcs route through `__GSHandlerCheck_SEH`.
