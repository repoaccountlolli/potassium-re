STATUS: COMPLETE
Fork: F64 (full XOR-C4 string decode + categorize)
Phase: finished — report at `2026-11-29-F64-xorc4-strings-full.md`

Counts (both ASCII + UTF-16LE combined):
- Total XOR-C4 strings:        14,681
- DLL names decoded:           31 (full list byte-cited)
- API names decoded:           ~119 (full list byte-cited)
- libc / UCRT names:           49
- CryptoPP + libcurl + mbedTLS error strings: ~1,250
- vcpkg build-host leaks:      9 (mbedTLS path 0x423DC0 onward)
- Luau VM strings at rest:     0 (reconfirms F15)
- Roblox vocab at rest:        1 (`"##Instances"` @ 0x18047E8A8)

Phase C implications:
- One XOR-0xC4 post-link pass covers everything in .rdata (strings + pointers + metadata dirs)
- Runtime decryptor lives in `loader.exe` (per F11)
- Build process must sanitize vcpkg path leaks
- Anti-grep 1-byte corruption (`intdll.dll` / `sebscript`) worth cloning
