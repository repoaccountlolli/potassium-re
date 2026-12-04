# F16 — vtable candidates STATUS = DONE

**Final deliverable:** `2026-11-29-F16-vtable-candidates.md` (395 lines).

## Headline

Raw `.rdata` of Potassium.dll contains **zero** pointers to `.text`. After per-byte XOR 0xC4 of the whole section: 9,250 decoded `.text` pointers, **360 runs of ≥3 slots**.

- **1 giant run** at `VA 0x1803EC030`, **3,705 slots** = CFG dispatch table (`GuardCFDispatchFunctionPointer`).
- **~359 small-to-medium runs** (3–256 slots) = class vtables + jump tables. Multiple 66-slot clusters around `0x180481AA0 — 0x180482BE8` look like a family of related class vtables.

**Phase-C conclusion:** Potassium XOR-0xC4 encrypts the ENTIRE `.rdata` section — not just metadata directories. The CorvusExec clone needs a post-link pass to XOR the whole shipped `.rdata`, plus a TLS-callback or DllMain-head decrypt stub.

## Byte-cite chain

1. `mcp__rea__open_binary` → SHA256 `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233`
2. `mcp__rea__list_segments` → `.rdata` VA `0x1803EB000 — 0x1804DD800`, `.text` VA `0x180001000 — 0x1803EAE00`
3. `pefile.PE(Potassium.dll)` offline read of `.rdata` 124,160 QWORDs → 0 raw `.text` hits, 9,250 after XOR-0xC4
4. Run enumeration, prev-QWORD RTTI classification, slot-content dump → full deliverable
