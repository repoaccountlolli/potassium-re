---
fork: F213
scope: identify REAL Luau cb trio install site (interrupt NULL + userthread + preresume within ~100 bytes, same reg)
status: IN_PROGRESS
started: 2026-11-30
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
candidates: 0x180001b48, 0x180074920, 0x18008a411, 0x180109450, 0x180121ff8, 0x180167971, 0x18034474e
excluded: 0x1803423d0 (F31: libcurl SMTP Curl_easy +0x6F8)
---

Prior art ingested: F140 (6F8 enum, 0 Luau), F141 (6B8 enum, 3 Luau), F142 (6A8-NULL enum, 3 sites paired w/ userthread), F143 (trio reconciliation IN_PROGRESS), F145 (preresume search, all 8 6F8 non-Luau), F31 (libcurl SMTP site), F21 (plan §1 falsified).

Approach:
1. Open binary via REA
2. For each candidate 6F8 site: inspect ±0x100 window, read containing fn, search for paired 0x6B8 write and 0x6A8 NULL on same base reg
3. Rank trios: all-3 same-reg within 100 bytes = real Luau cb-install anchor

Next: emit FINAL deliverable with trio VAs or declare no-static-trio-exists if negative.
