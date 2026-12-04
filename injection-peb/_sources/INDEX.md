# injection-peb/ - file index

Auto-generated 2026-11-30. One row per file with scope + status. Sorted by filename.

| File | Size | Status | Scope / headline |
|---|---|---|---|
| `_F19_callsites.json` | 147.2 KB |  | { |
| `_F19_final.json` | 198.8 KB |  | { |
| `_F19_iat_map.json` | 109.4 KB |  | [ |
| `2026-11-29-F09-enigma-unpacker-entry.md` | 7.9 KB |  | Enigma/VMP unpacker entry signature search |
| `2026-11-29-F110-delay-import.md` | 2.2 KB |  | PE DataDirectory[13] IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT |
| `2026-11-29-F11-iat-lazy-resolver-body.md` | 13.5 KB |  | F11-iat-lazy-resolver-body |
| `2026-11-29-F128-input-inject.md` | 10.2 KB | DONE | SendInput / raw input / keyboard / mouse injection sites |
| `2026-11-29-F151-anti-tamper-panic.md` | 11.9 KB |  | F151 — FUN_18022a890 walk: NOT anti-tamper panic, actually JSON command handler |
| `2026-11-29-F152-module-walker.md` | 12.5 KB | COMPLETE | module walker subsystem 0x180219890..0x1802c760a — enumerate top-level procs, trace PEB access, FNV-1a hash scheme, confirm Ldr walk |
| `2026-11-29-F163-peb-hashes-13-24.md` | 17.3 KB | DONE | resolve sites 13-24 of 36 PEB-walk hash sites in Potassium.dll |
| `2026-11-29-F164-peb-hashes-25-36.md` | 17.3 KB |  | PEB-walk FNV-1a hash resolution, sites 25-36 of F51's 36-site catalog |
| `2026-11-29-F172-loader-exe.md` | 16.9 KB |  | Find Potassium's loader.exe, full PE overview, byte-cite, does it embed Potassium.dll |
| `2026-11-29-F173-loader-iat-resolver.md` | 10.4 KB | done | F173 — Potassium loader XOR-C4 IAT resolver walk |
| `2026-11-29-F174-loader-manual-map.md` | 16.1 KB | FALSIFIED — Potassium ships NO manual... | loader.exe → Potassium.dll manual-map call sequence |
| `2026-11-29-F205-injection-mechanism.md` | 9.7 KB |  | F205 — Potassium.exe is NOT the injector |
| `2026-11-29-F207-loader-full.md` | 25.8 KB | COMPLETE | Potassium.exe — the loader (= the Tauri+wry desktop editor, NOT the injector) |
| `2026-11-29-F232-injector-helper.md` | 11 KB |  | Injector helper binary discovery |
| `2026-11-29-F250-shmem.md` | 6.3 KB |  | DLL↔EXE Tauri IPC channel — what carries bytes between Potassium.dll and Potassium.exe |
| `2026-11-29-F268-inner-mapper.md` | 4.9 KB | REFUTED — target file does not exist ... | F268 inner bin\Potassium.exe 14.5MB manual mapper deep RE |
| `2026-11-29-F51-rbx-module-walk.md` | 12.2 KB |  | PEB walk / LDR_DATA_TABLE_ENTRY traversal / hashed API resolver primitive |
| `2026-11-29-F52-peb-teb.md` | 11.5 KB |  | F52 PEB/TEB gs: segment access |
| `2026-11-29-F53-virtualquery.md` | 8.2 KB | COMPLETE | VirtualQuery / NtQueryVirtualMemory scan patterns in Potassium.dll |
| `2026-11-29-F55-registry.md` | 9.4 KB |  | F55 |
| `2026-11-29-F68-valloc.md` | 6.9 KB |  | F68 |
| `2026-11-29-F69-nt-mapview.md` | 6.8 KB | COMPLETE | F69 — NtMapViewOfSection / CreateFileMapping / manual-map primitives |
| `2026-11-29-F72-alloc.md` | 8.9 KB |  | F72 — Allocator call-site inventory (Potassium.dll) |
| `2026-11-29-F73-veh.md` | 11.5 KB |  | F73 — AddVectoredExceptionHandler + SetUnhandledExceptionFilter |
| `2026-11-29-F75-indirect-boundary.md` | 12.6 KB |  | F75 — readable→indirect-dispatch boundary site enumeration |
| `2026-11-29-F85-filemapping.md` | 6.8 KB |  | F85 — CreateFileMappingW / MapViewOfFile / shared memory |
| `2026-11-29-potassium_imports.json` | 14.6 KB |  | { |
