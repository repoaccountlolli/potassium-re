---
date: 2026-11-30
fork: F295
scope: 510-API bootstrap IAT FNV-1a seed pool enumeration
status: IN-PROGRESS
---

# F295 bootstrap IAT STATUS

Targets:
- DLL-A: `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll` (10,548,736 B, SHA `e3a3338…`, 2026-11-11 23:00:09 UTC)
- DLL-B: `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\bin\Potassium.dll` (10,582,016 B, SHA `2f7e7a1c…`, +33KB over A)
- EXE: `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\Potassium.exe` (28.5MB Tauri outer)

Approach: open both DLL builds + outer EXE, XOR-C4 decrypt IMPORT directory, count per-DLL APIs, sample-verify FNV-1a, locate Rust map.rs mapping body in EXE.
