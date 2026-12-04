# posture/ - file index

Auto-generated 2026-11-30. One row per file with scope + status. Sorted by filename.

| File | Size | Status | Scope / headline |
|---|---|---|---|
| `2026-11-29-F01-pe-header-deep.md` | 15.7 KB |  | DOS header + DOS stub + Rich signature + NT+Optional headers + section header table (first 0x1000 of file + overlay sanity-check) |
| `2026-11-29-F02-text-section-map.md` | 15.2 KB |  | Potassium.dll .text byte-level readability map |
| `2026-11-29-F03-entries.json` | 1384.6 KB |  | [{"idx": 0, "begin": 4096, "end": 4215, "unwind": 4850832, "size": 119, "first8": "4883ec28b9180000", "sect": ".text"}, {"idx": 1, "begin... |
| `2026-11-29-F03-pdata-runtime-function.md` | 892.4 KB |  | Potassium RE — F03: .pdata RUNTIME_FUNCTION table enumeration |
| `2026-11-29-F04-reloc-content.md` | 10 KB | COMPLETE | .reloc section content walk |
| `2026-11-29-F05-empty-data-dirs.md` | 10 KB |  | PE DataDirectory slots 0, 2, 3, 4, 7, 8, 11, 13, 14, 15 |
| `2026-11-29-F06-syscall-stub-scan.md` | 8.5 KB |  | F06 — syscall stub scan |
| `2026-11-29-F08-entropy-map.md` | 27.5 KB |  | F08 — entropy map whole-file @ 4KB resolution |
| `2026-11-29-F102-top20-hubs.md` | 8.8 KB |  | F102 — top-20 most-called hub functions in Potassium.dll |
| `2026-11-29-F123-crt-xcu-initers.md` | 11.4 KB | COMPLETE | F123 |
| `2026-11-29-F12-readable-procedure-inventory.md` | 8.9 KB |  | readable procedure inventory |
| `2026-11-29-F13-function-xref-map.md` | 21.5 KB | complete | F13 — function-to-function xref map (readable callers/callees) |
| `2026-11-29-F179-msvc-flags.md` | 12.2 KB |  | Inferred MSVC cl.exe + link.exe flags from byte evidence |
| `2026-11-29-F199-yara-patterns.md` | 19.9 KB |  | YARA-visible byte-pattern scan of Potassium.dll |
| `2026-11-29-F200-exports.md` | 6.7 KB |  | Potassium.dll export directory bytes vs Plan §2 "0 exports" / F178 "size=0" |
| `2026-11-29-F201-resources.md` | 4.5 KB |  | PE DataDirectory[2] RESOURCE walk |
| `2026-11-29-F204-dllmain-self-resolver.md` | 23.2 KB |  | F204 — DllMain self-resolver hypothesis test |
| `2026-11-29-F22-fun-18001A840-hub.md` | 12.5 KB | complete | FUN_18001A840 walk — largest coalesced procedure (248,834 bytes) |
| `2026-11-29-F28-security-cookie-path.md` | 6.5 KB |  | F28 |
| `2026-11-29-F44-ca-certs.md` | 7.5 KB |  | F44 — embedded CA certificates / trusted roots |
| `2026-11-29-F54-file-paths.md` | 9.5 KB |  | file-path strings — %APPDATA%, %LOCALAPPDATA%, %TEMP%, %USERPROFILE%, .lua, .luau, .cfg, .json, .log |
| `2026-11-29-F60-file-function.md` | 8.4 KB | done | __FILE__ / __FUNCTION__ / assert leak hunt |
| `2026-11-29-F61-rich-header.md` | 8 KB |  | Rich header toolchain breakdown |
| `2026-11-29-F62-data-init.md` | 14.3 KB |  | .data initialized non-zero 32B regions |
| `2026-11-29-F66-zero-tail.md` | 5.7 KB |  | F66 — 5MB zero tail (0x50F600→EOF) byte breakdown |
| `2026-11-29-F67-section-chars.md` | 6 KB |  | F67 — Potassium.dll section Characteristics flag decode |
| `2026-11-29-F70-ctor-chain.md` | 8.5 KB |  | F70 — static C++ initializer chain (_CRT_INIT path) |
| `2026-11-29-F79-pogo-iltcg.md` | 10.2 KB | COMPLETE | F79 |
| `2026-11-29-F91-checksum.md` | 3.5 KB | complete | F91 — PE OptionalHeader.CheckSum verify |
| `2026-11-29-F93-alignment.md` | 7.7 KB |  | Potassium.dll PE section alignment validation |
| `2026-11-29-F98-env-vars.md` | 9.2 KB |  | F98 — getenv / GetEnvironmentVariable* call sites + env var names Potassium actually reads |
