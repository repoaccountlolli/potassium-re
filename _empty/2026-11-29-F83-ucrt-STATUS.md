# F83 — UCRT stdio name table full decode

DONE

- 169 API names + 12 `api-ms-win-crt-*-l1-1-0.dll` DLL names XOR-C4 decoded from `0x1804dc989`
- F07's 12-entry sample confirmed byte-for-byte
- Added 157 names beyond F07
- Scope correction: table is NOT UCRT-only; covers 12 DLLs (UCRT subset + KERNEL32 + WS2_32 + CRYPT32 + ADVAPI32)
- Deliverable: `2026-11-29-F83-ucrt.md`
