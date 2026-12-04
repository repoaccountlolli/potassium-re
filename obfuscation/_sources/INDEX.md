# obfuscation/ - file index

Auto-generated 2026-11-30. One row per file with scope + status. Sorted by filename.

| File | Size | Status | Scope / headline |
|---|---|---|---|
| `2026-11-29-F07-xor-c4-pattern-scan.md` | 13.7 KB | COMPLETE | F07 — XOR-0xC4 obfuscation pattern full scan |
| `2026-11-29-F122-blob-470000-decode.md` | 16 KB |  | multi-key decode of 64KB blob @ VA 0x180470000 (F09 "encrypted 64KB blob" + F38 "metatable dispatch lives here") |
| `2026-11-29-F127-utf16-strings.md` | 10 KB |  | UTF-16LE strings in .rdata of Potassium.dll (XOR-0xC4 decoded) |
| `2026-11-29-F166-jumptables-18-34.md` | 21.9 KB | complete | F166 jump tables ranks 18-34 enumeration + dispatcher trace |
| `2026-11-29-F167-jumptables-35-51.md` | 16 KB | complete | F167 jump tables ranks 35-51 — completes F165 + F166 |
| `2026-11-29-F17-jumptable-candidates.md` | 13.3 KB | complete | F17 jump table candidates |
| `2026-11-29-F193-stack-strings.md` | 9.7 KB | complete | stack-string detector on Potassium.dll — scan .text for `movabs rax,imm64 + mov [rsp±n],rax` and `mov DWORD [rsp±n],imm32` variants, deco... |
| `2026-11-29-F195-format-strings.md` | 18 KB | COMPLETE | format string catalog + sprintf-family callers (XOR-C4 decoded .rdata) |
| `2026-11-29-F248-mba-scope.md` | 7.7 KB | COMPLETE | MBA (Mixed Boolean Arithmetic) obfuscation scope walk on Potassium.dll .text |
| `2026-11-29-F257-enigma-unpack.md` | 10 KB | DONE | F257 Enigma unpacker discovery — did Potassium.dll use a packer at all? |
| `2026-11-29-F25-sse-xor-decrypt.md` | 7.4 KB | COMPLETE | F25 — FUN_180365890: NOT the XOR-C4 decryptor |
| `2026-11-29-F64-xorc4-strings-full.md` | 24.6 KB |  | F64 — full XOR-0xC4 string decode + categorize |
| `2026-11-29-F65-encrypted-blob.md` | 8.8 KB | resolved | F65 — "encrypted 64KB blob" @ file offset 0x470000 |
| `2026-11-29-F78-ghmoda-anomaly.md` | 8.2 KB | complete | F78 — GetModuleHandleA 3273 FF25 jmp anomaly |
