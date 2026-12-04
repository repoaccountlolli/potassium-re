# F28 STATUS

**COMPLETE** 2026-11-29.

Deliverable: `2026-11-29-F28-security-cookie-path.md`.

Verdict: /GS stays on in Phase C. Cookie at `0x1804DECC0` = MSVC default `0x00002B992DDFA232` at rest. `__security_init_cookie` is stripped (zero hits for the default-cookie 64-bit immediate across 5.3 MiB). 871 xrefs are all /GS prologue reads, no writers to the cookie. Plan §2 "SecurityCookie=0, /GS-" is wrong both ways. Byte-cited against 7 REA evidence IDs.
