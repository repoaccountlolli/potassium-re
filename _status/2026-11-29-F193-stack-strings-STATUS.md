---
fork: F193
status: COMPLETE
completed: 2026-11-29
headline: F23 stack-string obfuscation claim byte-refuted; Potassium.dll has no stack-string primitive at scale
deliverable: C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F193-stack-strings.md
---

F193 complete. Scanned 7 stack-store patterns + multi-dword runs over Potassium.dll's 3,841 KiB .text. Byte-level results:

- **movabs qword stack-stores (pattern 1+2):** 3804 raw hits, 0 word-like, 0 containing Luau API name bytes
- **dword stack-stores (patterns 3+4):** ~27k raw hits, 20 word-like
- **Multi-dword runs:** 0 runs of ≥2 consecutive stack-dword stores forming ASCII

**F23 refuted:** Zero occurrences of `math`/`getfenv`/`setfenv` byte-sequences anywhere in the 10.5 MB binary. F23's claim that Luau API names are stored as imm64 stack constants is byte-level unsupported.

**Real finding:** 20 word-like stack strings are:
- nlohmann JSON vocabulary (`true`/`false`/`null`) × 2 each
- Certificate/X.509 hex-serial fragments (5× 4-char hex tokens near `0x180124F..`)
- ImGui 4-byte random tokens near `0x180278000` and `0x180396000`
- Single-byte literals (`X`, `e` tail of "false", `0`)

**Phase-C implication:** no stack-string decoder primitive to port. Drop any plan to emit `KEY8("name")` macros for Luau globals — would be a YARA-visible delta vs Potassium. Keep (a) XOR-C4 over `.rdata` at build time, or (b) FNV-1a hash lookup against hashset (F118 primitive).

**Plan §2 correction:** the F23-sourced footnote claiming "0 plaintext Luau names via immediate-constant pattern" should be retracted. Potassium's Luau names come from `.rdata` XOR-C4 or host state, not instruction-stream immediates.

Binary closed. Fork one-shot complete.
