# F60 — __FILE__/__FUNCTION__/assert leak hunt — STATUS

**DONE** 2026-11-29 (fork F60)

Report: `2026-11-29-F60-file-function.md` (byte-cited, ≤400 lines).

**Verdict (one line):** Potassium's own tree is wholly scrubbed; the 28 XOR-0xC4 path leaks at rest are all from static deps (CryptoPP, mbedTLS 3.6.2 vcpkg port `bd2f1f8c2f`, libcurl, a font asset). Zero assert / `Assert` / `ASSERT` messages, zero PDB, zero `C:\Users\…`, zero `Potassium` / `CorvusExec` / `Byfron` / `Luau` strings plain or XOR-C4.
