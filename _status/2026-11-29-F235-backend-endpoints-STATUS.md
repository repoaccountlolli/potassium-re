---
status: DONE
completed: 2026-11-30
scope: F235 backend endpoint vocabulary walk
---

DONE. Headline: Potassium.dll has ZERO direct outbound backend endpoints — all cloud lives in Potassium.exe (Tauri launcher, Defender-quarantined). Only 4 URLs in DLL are libcurl-internal docs. Full report at `2026-11-29-F235-backend-endpoints.md`.

Phase C implication: CorvusExec runtime.dll should drop WinHTTP from its IAT; move all cloud to `corvus_external/`.

Open: Potassium.exe binary needs quarantine restore for complete inventory. Prior-fork byte-cites (F138/F175/F176/F226) reconstructed the launcher's endpoint vocabulary in §2.
