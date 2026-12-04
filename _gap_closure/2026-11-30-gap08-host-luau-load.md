# gap08: host RobloxPlayerBeta luau_load VA

Verdict: **luau_load VA = UNVERIFIED.** Host binary identified and hashed. Luau is compiled into the host (bytecode error strings present). No name table, no mangled Luau C-API symbol, and no direct code/data reference to the error strings was found, so no function VA is cited.

## 1. Host binary (byte-cited, this session)

| Field | Value | Source |
|---|---|---|
| Path | `C:\Users\dasti\AppData\Local\Roblox\Versions\version-2c6fd5e09aaf4cfa\RobloxPlayerBeta.exe` | `Get-ChildItem` equivalent via bash `ls` on `Versions\version-*` (only one version dir present) |
| Size | 143,850,960 bytes | `ls -la` |
| SHA256 | `dfdae08055af124973b6605f756ef394520164fd381b7287af8612d350f418de` | `certutil -hashfile`; REA `open_binary` returned the same digest |
| Architecture | PE32+ x86_64, ImageBase `0x140000000`, entry RVA `0x9366004` | pefile |
| Companion DLL | `...\RobloxPlayerBeta.dll`, 17,910,768 bytes, SHA256 `4a551a3e71c2f52ed9df4233b82a6d8a75051226db4f4255bbf150e535a9f355` | certutil |
| Build hash | folder name `version-2c6fd5e09aaf4cfa` matches `2c6fd5e09aaf4cfa`. Version string in exe: `0.748.0.7481526` (grep hit `RobloxPlayerBeta.exe:0.748.0.7481526`). Hash itself does not appear as text inside exe or dll (0 hits). | grep -ao |

Build match: folder name and version string agree with `2c6fd5e09aaf4cfa-0.748`. The hash is confirmed only via folder name, not as a string inside the binary.

Sections (exe, RVA / VirtualSize): `.text` 0x1000 / 0x643538C; `.rdata` 0x6438000 / 0x1C9F04A; `.data` 0x80D8000 / 0xD85A20; `.byfron` 0x9367000 / 0x252; `.rsrc` 0x9194000; `.reloc` 0x924E000.

pefile import table: 1 DLL, 1 import (as parsed). Did not count the full import set. The memory IAT numbers (128 for our runtime) are unrelated to this host binary.

## 2. Name-string search (luau_load / luau_compile / lua_newstate / lua_pcall)

- `grep -ao` for `luau_load|luau_compile|lua_newstate|lua_pcall` on the exe: **0 hits**. Same on the dll: **0 hits**.
- `grep` for `luaD_|luaU_|luaL_|luaV_|luaC_` on both: **0 hits**.
- Mangled `@Luau@@...load|compile` on both: **0 hits**.
- Conclusion: no release C-API names survive in this build. The name-table route (RVA32 pointers to the name strings) has nothing to start from.

Luau-related strings that DO exist (exe only; dll has none):
- `Luau::CodeGen::SharedCodeGenContext`, `Bytecode::BytecodeGraphSerializer@PEAUlua_TValue@@`, `Luau::Config`, `LuauUniqueReferenceReportProcess::runProcess`.
- `lua_exception: runtime error` / `syntax error` / `not enough memory` / `error in error handling` / `unexpected exception status`.

## 3. Bytecode loader error strings (the luau_load anchor)

Found by pefile byte search in exe (`find` on raw file, mapped via pefile):

| String | File offset | RVA | VA |
|---|---|---|---|
| `%s: bytecode version mismatch (expected [%d..%d], got %d)` | 0x72C7B6C | 0x72C976C | 0x1472C976C |
| `%s: bytecode type version mismatch (expected ...)` (prefix `bytecode type version mismatch`) | 0x72C7B2C | 0x72C972C | 0x1472C972C |
| `%s: bytecode corrupted` | 0x72C7B14 | 0x72C9714 | 0x1472C9714 |

These are the Luau `luau_load` loader error formats (version check, type-version check, corrupt check). The text matches Luau's loader. This is consistent with `luau_load`, but it does not establish the function. The function has not been located.

## 4. Xref search (why no VA)

Scanned for references to the three error-string VAs (`0x1472C976C`, `0x1472C972C`, `0x1472C9714`):

1. **Direct RIP-relative** (`lea reg,[rip+disp32]`, every 4-byte window in every executable section, instruction end offsets +0..+5): **0 hits.**
2. **Absolute 64-bit pointer** (`QWORD 0x1472C976C` anywhere in file): **0 hits.**
3. **RVA32 pointer** (`DWORD 0x72C976C` anywhere in file): **0 hits.**

So no plain x64 reference reaches these strings. Likely causes, not verified:
- The Luau loader is reached through an indirect path (MBA-obfuscated address, lazy resolver, or a register-built pointer). Memory says the Byfron/Hyperion code is MBA-obfuscated (`RobloxPlayerBeta.dll .byfron`), and the `.byfron` section is in the exe too (0x9367000).
- Roblox may keep the error formats in a separate table. Not checked.

No function VA is therefore cited. Anything written as `luau_load = 0x...` would be a guess.

## 5. Bonus targets

- `luau_compile`: **UNVERIFIED.** No name, no mangled symbol, no string anchor found.
- `lua_newstate`: **UNVERIFIED.** No name hit. No anchor string found.
- `lua_pcall`: **UNVERIFIED.** No name hit. No anchor string found.

## 6. REA status and blocker

- `open_binary` on the exe: succeeded (sha matched).
- `inspect_pe_resources` on the exe: hit the 64 MiB default cap. Re-run with `max_file_bytes=536870912` stalled for 1800 s with no response.
- `search_strings` (Ghidra provider) on the exe: `provider_timeout`, then the error response exceeded the MCP 10 MiB budget. Auto-analysis of a 143 MB PE does not complete in REA.
- REA's shared session also showed `Potassium.dll` (`C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll`, sha `e3a3...22233`) as the open target during one query. Those results were discarded. Any future REA result must be checked against the subject sha before use.
- `close_binary` called at end.

## 7. Next steps (to close gap08)

1. Run REA on the **dll** (17.9 MB, under the 64 MiB default) for `bytecode version mismatch` xrefs. Verify `subject.digest` equals `4a551a3e...` on every result.
2. If the dll has no hit either, search the exe for the error-format pattern via byte-level MBA decode of nearby `mov r64, imm64` instructions. Not started.
3. Cross-check against Luau source layout once the loader function is found: look for the `version < MIN || version > MAX` compare before the error call.

Scratch: `C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\gap08\scan.py` (pefile header/xref scanner, not a deliverable).
