DONE 2026-11-29

Verdict: `CORVUS_CB_PRERESUME_OFF = 0x6F8` is CORRECT for Roblox 0.747+.

Struct.hpp documents upstream Luau 0.670 (cb @ gS+0x638). runtime.cpp:113-129 hardcodes Roblox 0.747+ layout (cb_base=0x6A0, Δ+0x68 from upstream). Triple-witness live RE on sister build 0.7461267 (per RE/cb-slot-offset-reconciliation-2026-11-14.md) confirms `[rax+0x6A8]` for cb.interrupt → cb_base=0x6A0 → cb.preresume=0x6F8.

F253 refutation was based on Struct.hpp. Struct.hpp is upstream-shape, not Roblox-shape. F253 wrong.

Plan §1 refutation stands for a different reason: the three VAs in Potassium.dll (0x1803423D0 / 0x18034C2DF / 0x18034C2E6) hit the right offsets (0x6F8/0x6B8/0x6A8) but against a libcurl Curl_easy struct, not Luau global_State. Install site elsewhere in Potassium.dll is unresolved at rest (F252 indirect-dispatch walk pending).

Phase D guidance: use existing runtime.cpp CORVUS_CB_PRERESUME_OFF = 0x6F8. Don't byte-copy Potassium.

Prior kill-notice `2026-11-29-plan-section1-FULL-KILL.md` needs amendment — its ABI claim (via F253) is incorrect; the offsets are right, the specific Potassium VAs are wrong (libcurl, not Luau). Amended text in this deliverable §"Plan §1 refutation status — amended".
