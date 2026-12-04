# F21 — cb-install disambiguation STATUS

DONE 2026-11-29 (fork F21)

**Verdict:** libcurl, not Luau. Plan §1 VAs at `0x1803423D0`, `0x18034C2DF`, `0x18034C2E6` are **false positives** — libcurl SMTP/POP3/FTP protocol state-machine installs, NOT Luau cb.preresume/userthread/interrupt installs.

Byte evidence: handler at `0x180343AE0` touches XOR-C4 decoded strings `"Got unexpected smtp-server response: %d"`, `"STARTTLS denied %d"`, `"EHLO %s"`, `"HELO %s"`, `"MAIL failed: %d"`, `"RCPT failed: %d"`, `"SMTPUTF8"`. 12-case switch on `+0x738` = SMTP state enum, not Luau co.status.

8 total `mov [r64+0x6F8], r64` sites in binary; 0 are Luau cb installs. 0 writes via r8-r15.

Final report: `2026-11-29-F21-cb-install-disambiguation.md` (489 lines).

**Phase C blocker:** cannot byte-copy Potassium's "cb-install" — it's libcurl. Needs new anchor from F15 (Luau bytecode constants).
