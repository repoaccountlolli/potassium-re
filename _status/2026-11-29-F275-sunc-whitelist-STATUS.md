---
date: 2026-11-29
scope: F275 sUNC whitelist + registration site enumeration
status: COMPLETE
---

Build-A opened (10,548,736 B, SHA e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233, prior F-series baseline).

4 scan passes complete:
- Pass 1 (null-strict, 4 enc × 150 names): 1/150 hit
- Pass 2 (substring, 5 enc × 138 names): 13/138 hit — the 12 Potassium-own lambdas (F160 catalog + Drawing/WebSocket metatable names)
- Pass 3 (FNV-1a 32/64, 3 variants × 120 names): 0/120 hit
- Pass 4 (Lua auxlib strings, 13 names × 3 enc): 0 hits

Deliverable: `2026-11-29-F275-sunc-whitelist.md` — negative-at-rest finding + Phase C recipe.

Headline: Potassium.dll at rest contains only 12 Potassium-own lambda names (Caesar+5 encoded in .data between VA 0x1804e06b7..0x1804e1263). The canonical sUNC surface (100+ names: hookfunction/getrawmetatable/debug.*/crypt.*/fs/input/drawing/raknet/oth/identity) is ABSENT. Conclusion: sUNC vocabulary lives in the Tauri outer UI's Luau preamble, prepended to every user script before ixws-JSON dispatch to the runtime DLL.

Binary closed. No commits.
