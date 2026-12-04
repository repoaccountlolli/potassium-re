# F165 — Jump tables 1-17 enumeration — STATUS

Status: **IN-PROGRESS**
Started: 2026-11-29
Scope: enumerate first 17 switch dispatch jump tables in Potassium.dll, byte-cite each

Target binary: `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll` (10,548,736 B, SHA256 `e3a3338...`)

Method:
1. Scan `.rdata` for aligned sequences of 4-byte little-endian offsets within `.text` bounds (jump tables often live at end of containing proc's `.pdata` region or in `.rdata`)
2. For each candidate, backtrace to dispatcher insn (`jmp [reg*4 + table]` or `jmp [rip+table_rva + idx*4]`)
3. Byte-cite table VA, entry count, entry size, containing proc, switch-var role
