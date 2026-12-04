# F38 — metatable op sites
STARTED 2026-11-29 ~19:18 UTC
Fork: F38 (Luau metatable ops in Potassium.dll)
Status: **DONE** 2026-11-29 ~19:25 UTC
Verdict: **NEGATIVE** — zero at-rest byte evidence for `lua_*metatable`, `lua_raw*`, `getrawmetatable`/`setrawmetatable`, `getrawfield`/`setrawfield`, `setreadonly`/`isreadonly`, `getfenv`/`setfenv`, `hookmetamethod` under plain FNV-1a 32, XOR-C4 FNV-1a 32, plain ASCII, or XOR-C4 ASCII.
Final: `2026-11-29-F38-metatable-ops.md` (byte-cite discipline held; every negative tied to a `search_bytes` evidence_id).
Phase-C implication: direct Luau struct touch or loader-resolved host C-API — no clone-side hash table at rest.
