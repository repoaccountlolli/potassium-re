---
status: DONE
started: 2026-11-29
scope: F19 — Windows API call-site inventory (readable .text)
binary: Potassium.dll (10,548,736 bytes)
---

Final report written to `2026-11-29-F19-windows-api-fingerprint.md` (525 lines).

## Summary

- 484 IAT slots across 26 DLLs decoded.
- IMPORT descriptors + OFT thunks + name strings are ALL XOR-0xC4 obfuscated on disk (extends parent's LoadCfg/TLS/Debug XOR-C4 discovery to IMPORT).
- 459 by-name, 25 by-ordinal (WS2_32 mostly).
- 479/484 slots live at rest (5 MSVCP140/string dead slots called only from Enigma).
- 4153 FF15 call sites + 2937 FF25 jmp sites scanned in .text (raw 0x400, VA 0x180001000, size 0x3E9E00).
- 0 lazy-resolved slots inside IAT data dir at rest.
- Hot anomaly: KERNEL32!GetModuleHandleA with 3273 FF25 jmps — Potassium's hottest trampoline.
- Zero WinHttp/InternetOpen imports — TLS done by hand via CRYPT32/bcrypt.
- Memory APIs (VirtualAlloc/Protect) NOT declared — resolved at runtime via GetProcAddress.
- Debug-detection APIs (IsDebuggerPresent/DebugBreak/OutputDebugString) NOT declared.
- Registry READ ONLY (RegGetValueW / RegQueryValueExA + RegOpenKey + RegCloseKey; zero RegSet/RegDelete).

JSON artefacts next to the report: `_F19_iat_map.json`, `_F19_callsites.json`, `_F19_final.json`.
