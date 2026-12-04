# F123 STATUS — .CRT$XCU 3,701 static initializer slot inventory

**State:** COMPLETE
**Finished:** 2026-11-29
**Deliverable:** `2026-11-29-F123-crt-xcu-initers.md`

## Headline

- **F79 CORRECT** on "3,721 live ctors" (actual: **3,701 slots**, ~3,691 live after padding; minor arithmetic slip).
- **Fork B WRONG** on "_initterm = `b0 01 c3` stub". That byte pattern @ VA `0x018011D9C0` is F33's vtable common-fallback stub, not `_initterm`. Verified: only ONE `b0 01 c3` in `.text` is preceded by `0xCC` int3-padding (function boundary), and it matches F33's labeled fallback exactly.
- **.CRT$XCU is XOR-0xC4 encoded at rest**, confirming F07 "whole .rdata is XOR-C4". Both XCA/XCZ sentinels decode to plaintext NULL.
- **Execution mechanism:** loader.exe (per F11) decrypts the `.rdata` XOR-C4 blob before transferring control; standard MSVC `_initterm` then walks the plaintext ctor table and fires all 3,691 ctors.
- **Phase-C implication:** cannot stub `_initterm`. Static-link mbedTLS+libcurl+CryptoPP+nlohmann+ixws naturally produces matching ctor density; post-link XOR-C4 pass encrypts the whole block; loader.exe decrypts before DllMain.

## Files

- `2026-11-29-F123-crt-xcu-initers.md` — 7-section deliverable with byte-cited evidence, 5 decoded ctor body samples, Phase-C recipe
- `2026-11-29-F123-crt-xcu-initers-STATUS.md` — this file

## Cross-refs

Reconciles **F79 §6** (ctor count) and **Fork B** (`_initterm` stub claim) via **F33** (vtable fallback label at same VA). Confirms **F07** (XOR-C4 covers .rdata including CRT tables) and **F11** (loader.exe does the pre-DllMain decrypt).
