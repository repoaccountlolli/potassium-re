# F54 — file path strings — STATUS

STARTED 2026-11-29
Binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
Scope: search for %APPDATA% / %LOCALAPPDATA% / %TEMP% / %USERPROFILE% / .lua / .luau / .cfg / .json / .log — plain and XOR-C4 encoded. Byte-cite every hit.

**DONE 2026-11-29.** Deliverable: `2026-11-29-F54-file-paths.md`.

Headline: **Potassium has zero filesystem config/log footprint.** No `%APPDATA%`, `%LOCALAPPDATA%`, `%TEMP%`, `.lua`, `.luau`, `.cfg`, `.json`, `.log`, `.ini`, `.exe`. Only on-disk reads = `HOME` + `USERPROFILE` env vars (single use each, inside libcurl `.netrc` parser). 21 `.dll` hits = IAT lazy-resolver DLL names (ntdll, shcore, WS2_32, kernel32, Crypt32). `.txt` + `Temp` + `Local` hits are all HTTP/libcurl/mbedTLS string-table noise, not filesystem.

Phase C: clone runtime must mirror zero-FS-footprint posture. All state in-memory; script bytes arrive over WebSocket control channel.
