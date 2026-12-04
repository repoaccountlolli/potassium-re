# F50 STATUS — Roblox/Byfron/Hyperion string hunt

**COMPLETE.**

Headline: Potassium stays anonymous in plain / UTF-16 / XOR-C4 encodings for `Roblox` / `Byfron` / `Hyperion` (all 15 variants = 0 hits). Under the Caesar+5 RTTI layer Fork E discovered, **ONE hit**: `.data` @ `0x1804e9834` = `.?AVRobloxEncoder@@` + adjacent `.?AVBytecodeEncoder@Luau@@`. Potassium ships a derived Luau::BytecodeEncoder class, naming Roblox via encoded RTTI — not plain. Byfron and Hyperion absent in every encoding.

See final: `2026-11-29-F50-roblox-strings.md`.
