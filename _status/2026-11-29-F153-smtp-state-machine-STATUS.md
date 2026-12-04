---
fork: F153
status: COMPLETE
date: 2026-11-29
scope: FUN_180343AE0 full disasm — confirms libcurl SMTP state machine (F31 falsification seal)
---

**COMPLETE.** FUN_180343AE0 is libcurl `smtp_statemach_act` — 13-state switch on `+0x738` (SMTP_STOP..SMTP_QUIT), SMTP response codes (220/250/354/553) as literals, decoded error string `"Got unexpected smtp-server respo[nse]"` at 0x180407ae0, CURLE_* return codes, Curl_handler vtable assignment to conn->+0x3b0. See `2026-11-29-F153-smtp-state-machine.md` for full report.

F31 falsification sealed. Plan §1 cb-install row must be retracted.
