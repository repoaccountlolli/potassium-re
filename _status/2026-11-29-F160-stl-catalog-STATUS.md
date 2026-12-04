---
date: 2026-11-29
fork: F160
status: COMPLETE
scope: 52 STL class catalog via Caesar+5 RTTI
binary: Potassium.dll (10,548,736 B)
method: pefile + python (read-only), COL scan with XOR-0xC4 decode
---

- Total STL TypeDescriptors in F191 JSON: **52** (directive said "22" — actual 52)
- Resolved COL + vtable: **33** (polymorphic STL classes with function dispatch)
- Non-polymorphic (correctly zero vtable at rest): **19** (basic_string, ios_base, _Facet_base, ctype_base, _Ref_count_base pure-virtual, _Func_base pure-virtual, etc.)
- All 33 vtables XOR-0xC4 encoded in `.rdata` — slot ptrs decode to `.text` after byte-wise XOR
- All COLs XOR-0xC4 encoded — TD RVA at COL+0x0C stored as XOR-C4 4-byte word
- MSVC STL identity confirmed (VS2022 / MSVC 14.31+ via `_Node_*` regex internals + `_Func_impl_no_alloc` naming scheme)
