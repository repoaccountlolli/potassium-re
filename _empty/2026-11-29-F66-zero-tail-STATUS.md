# F66 STATUS — COMPLETE

Done 2026-11-29. Final: `2026-11-29-F66-zero-tail.md`.

**Verdict**: 5 MiB tail = pure 0x00, confirmed 1280/1280 4KB windows + 320/320 16KB windows + last 256 bytes. `CERTIFICATE_TABLE` = (0,0), unsigned. Overlay is cosmetic size-inflation, no PE-structural role. Phase C: optional post-link zero-append, low priority (only matters if YARA keys on file size).
