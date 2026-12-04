---
date: 2026-11-29
scope: F253 cb-install branch-B non-NULL interrupt walk
status: DONE
---
Verdict: branch-B at 0x18034C3B0 is **libcurl** (CURLE_FTP_WEIRD_SERVER_REPLY 0x19 at r12+0x14 adjacent).

**Collateral (major):** Plan §1's "cb.preresume=gS+0x6F8 / cb.userthread=gS+0x6B8 / cb.interrupt=gS+0x6A8" offset model is structurally impossible against canonical Luau 0.748 layout from `include/Struct.hpp`:
- cb (lua_Callbacks) lives at gS+0x638..0x6A7
- gS+0x6A8..0x6C7 = ptrenckey[4]
- gS+0x6F8 = +0x20 inside ecb (lua_ExecutionCallbacks), not cb

See FINAL for full disasm + byte cites.
