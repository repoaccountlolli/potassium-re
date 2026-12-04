---
date: 2026-11-29
scope: F258 vcpkg / build path leak walk
status: COMPLETE
---

Report at `2026-11-29-F258-path-leak.md`.

Headline: paths leak only in XOR-0xC4 encoding (plain + UTF-16LE = 0 hits). 9 mbedTLS vcpkg paths (`C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\*.c`) + 4 cryptopp paths (`C:\cryptopp\*_simd.cpp`). Zero Luau/curl/ix/nlohmann/zstd/monaco/rust/user-home/PDB/VS/triplet leaks.

Fingerprint: **mbedtls tag `v3.6.2-bd2f1f8c2f`** (vcpkg's exact source commit identity).
