---
fork: F163
status: DONE
started: 2026-11-29
completed: 2026-11-29
scope: resolve sites 13-24 of 36 PEB-walk hash sites in Potassium.dll
---

Sites 13-24 all resolved (12/12, 0 unresolved). Report: `2026-11-29-F163-peb-hashes-13-24.md`.

| Site | API |
|------|-----|
| 13 | FillConsoleOutputAttribute |
| 14 | SetConsoleCursorPosition |
| 15 | rand |
| 16 | BCryptGenRandom |
| 17 | RegOpenKeyExA |
| 18 | RegQueryValueExA |
| 19 | RegCloseKey |
| 20 | OpenClipboard |
| 21 | GlobalAlloc |
| 22 | GlobalLock |
| 23 | GlobalUnlock (byte-cite only; semantic surprise noted in §Site 23) |
| 24 | SetClipboardData |

Clusters: `FUN_18023d330` = console-clear (sites 11-14). `FUN_180243450` = random-ASCII-string. `FUN_180243f90` = BCrypt random fill. `FUN_18027dd10` = registry read triplet (HKLM, ANSI). `FUN_18027e8d0` = clipboard write CF_UNICODETEXT (sites 20-24, continues into F164).
