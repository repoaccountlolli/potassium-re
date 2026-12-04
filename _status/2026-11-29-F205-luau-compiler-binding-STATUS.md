STATUS: complete-partial
Fork: F205
Target: Potassium.dll Luau compiler binding
Finished: 2026-11-29

Byte-cited this session:
- 64 B @ file 0x481A40 (BytecodeBuilder vtable) — XOR-C4 decode anomaly, all slots identical 0x180162f10
- 32 B @ file 0x494660 (BytecodeBuilder COL) — XOR-C4 decode does not yield sensible COL fields

Byte-cited via prior F-forks (F15, F35, F77, F154, F282):
- BytecodeBuilder@Luau vtable VA 0x180481A40 (6 slots), COL 0x180494660, 2 TDs (plain 0x1804E1DC0 + Caesar 0x1804E33B0)
- BytecodeEncoder@Luau TD 0x1804E8258
- ParseError@Luau TD 0x1804DF120, CompileError@Luau TD 0x1804DF148 (shared type_info vfptr 0x180485b63)
- 15 Compile/Compiler visitor vtables (byte-cited VAs in §1.4)
- 84 Luau-namespace C++ class TDs in .data
- Zero Luau VM artifacts (0 bytecode magic / 0 opcode table / 0 LOP_* strings)
- Zero Luau C API FNV-1a resolutions (0 luau_load, 0 luau_compile, 0 lua_*)

Unresolved (explicit §7):
1. Luau::compile() entry VA — REA xrefs timed out (10 MB budget)
2. CompileOptions byte image in .rdata — direct pefile prefix scan pending
3. Caller of compile() — 3 candidates, none byte-cited
4. Host-dispatch VA — F282 overturned F15's libcurl-not-Luau site; real site hidden
5. BytecodeBuilder vtable slot targets — XOR-C4 decode gives identical 0x180162f10, needs live-mem verify

Output: C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F205-luau-compiler-binding.md (~230 lines).
No commits. REA binary open at exit (budget-exhausted, not explicitly closed).
