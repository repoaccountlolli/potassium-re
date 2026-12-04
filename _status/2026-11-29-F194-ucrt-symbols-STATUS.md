---
date: 2026-11-29
fork: F194
scope: UCRT symbol detector + usage profile
binary: Potassium.dll (10,548,736 B)
status: COMPLETE
---

See `2026-11-29-F194-ucrt-symbols.md`.

Summary: 13 api-ms-win-crt-* sublibs, 147 unique UCRT APIs at IAT `0x1803EBAD8..0x1803EBFC8`, 1508 total `.text` call sites (1189 FF15 + 319 FF25), 10 hot APIs (free=478, calloc=178, malloc=158, _errno=103, _invalid_parameter_*=101, abort=52, fclose=32, strncmp=33, _time64=24), 1 cold (`_wcsdup`=0), all modern UCRT naming (no legacy aliases), zero hashed-dispatch for UCRT.
