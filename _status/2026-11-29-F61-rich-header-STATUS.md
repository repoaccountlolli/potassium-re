# F61 — Rich header toolchain breakdown — STATUS

**DONE** Nov 29 2026, fork F61.

Deliverable: `2026-11-29-F61-rich-header.md`.

**Headline:** 14 entries decoded, XOR key `0x272F3078`, raw block @ file off 0x80–0x107. Linker = MSVC 14.41/14.42 (VS2022 17.11-17.12, build 36260), NOT 14.51 as F01 said. Multi-toolset static-link (VS2008 SP1 ancient obj + VS2022 17.4/17.5 vendored libs + VS2022 17.8 vendored libs + VS2022 17.11/17.12 final link). Rich header is NOT stripped; YARA doesn't anchor here. Phase C: let MSVC emit Rich normally, pin vcpkg libs for natural toolset mix.
