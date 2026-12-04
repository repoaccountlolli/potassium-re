---
fork: F152
status: COMPLETE
date: 2026-11-30
scope: module walker subsystem 0x180219890..0x1802c760a decomp
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
---

# F152 STATUS — COMPLETE

Deliverable: `2026-11-29-F152-module-walker.md`

Headline:
- 13 top-level procs use `gs:[0x60]` PEB access in subsystem range (35 sites total)
- Canonical template = FUN_18022d300: full `PEB.Ldr.InLoadOrderModuleList` walk + FNV-1a export-name hash resolver with per-call-site seed + prime 0x01000193 (confirms MEMORY #14 byte-exactly)
- Walker does NOT compare module names — hashes every module's export table looking for function-name hash match
- Stack-built strings: `"Potassium"`, `"CONOUT$"`, `"CONIN$"` via `mov qword [rsp+N], imm64` — absent from `.rdata`
- 5 (seed, hash) pairs inside FUN_18022d300 alone: resolves AllocConsole/GetStdHandle/GetConsoleMode/SetConsoleMode chain to init VT-100 debug console
- Entry FUN_180219890 is NOT a walker — it's a loader-comms JSON message builder + byte-stream deobfuscator (decodes incoming messages with authed/type/pid JSON schema)

Phase C: port walker verbatim, per-site seed, stack-built strings, XOR-C4 fn-ptr sentinels.

Binary closed (REA timeout on reopen after first session). No commits.
