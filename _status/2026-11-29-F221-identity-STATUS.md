---
status: DONE
finished: 2026-11-30
scope: F221
---

DONE. See `2026-11-29-F221-identity.md`.

BOTTOM LINE: Potassium.dll contains NO native identity/capability/getrenv primitives. 4 encodings × 20+ targets × FNV-1a → all zero. Control test (8 known-present UNC lambdas as Caesar+5 RTTI records) passed, so method is sound. Phase F cannot port identity primitives from Potassium — either match hypothesis "host already elevated at preresume time" (requires handler-body RE) or source from Madium/sUNC spec.
