# G2: PEB/LDR unlink in outer Potassium.exe

Binary: `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe`, 28,502,528 bytes, sha256 `f598bb944f5b83171dddd29e2633c1be0e37c9e9b1ae7d22d41d4843897259d1`, x86_64 PE.

## Verdict

**no evidence of explicit unlink. Likely never-linked (pure manual-map) for the injector path, but NOT confirmed: the Ghidra disassembly session failed, so no xref or disasm-level check was possible.**

## Evidence (byte-cited, this session)

Section table (raw parse of PE headers):
- `.text` VA 0x1000, VS 0xe9f2c7
- `.rdata` VA 0xea1000, VS 0xb8c2c0
- `.data` VA 0x1a2e000, `.pdata` VA 0x1a3a000, `.rsrc` VA 0x1b0c000, `.reloc` VA 0x1b28000

Import table (rea inspect_pe_imports, cross-checked by parsing the saved JSON):
- kernel32.dll (131 names): LoadLibraryA, LoadLibraryW, LoadLibraryExA, LoadLibraryExW, GetModuleHandleA, GetModuleHandleW, GetProcAddress, FreeLibrary, OpenProcess, CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, QueryFullProcessImageNameW, CreateProcessW, TerminateProcess, VirtualProtect, AddVectoredExceptionHandler, CreateJobObjectW, AssignProcessToJobObject.
- ntdll.dll (9 names): NtCancelIoFileEx, NtCreateFile, NtCreateNamedPipeFile, NtDeviceIoControlFile, NtOpenFile, NtReadFile, NtWriteFile, RtlGetVersion, RtlNtStatusToDosError. No LdrLoadDll, LdrUnloadDll, NtMapViewOfSection.
- ABSENT from every import table: VirtualAllocEx, WriteProcessMemory, CreateRemoteThread, NtMapViewOfSection, NtCreateThreadEx, LdrLoadDll, LdrUnloadDll.

Byte scans (Python over the raw file, not Ghidra):
- RemoveEntryList pattern `48 8B 01 48 8B 51 08 48 89 02 48 89 50 08` (mov rax,[rcx]; mov rdx,[rcx+8]; mov [rdx],rax; mov [rax+8],rdx): 0 hits.
- ASCII `Ldr`, `LdrLoadDll`, `LdrUnloadDll`, `RemoveEntryList`, `InLoadOrderLinks`, `InMemoryOrderLinks`, `NtMapViewOfSection`, `VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread`, `.byfron`: 0 hits each.
- `ntdll` hits at file offsets 0x16cad80, 0x16ddf54, 0x1a2922a. Context: 0x16cad80 is `ntdll.dll NtCreateKeyedEvent NtReleaseKeyedEvent NtWaitForKeyedEvent` (crate/std dependency table). 0x1a2922a is the import name table. 0x16ddf54 is a JS/crate string. None is an LDR reference.
- `PEB` hits (44) are all in .rdata at 0x1a2b1e2 and nearby, inside MSVC C++ std mangled names (`?_Xout_of_range@std@@...`). Not LDR-related.
- `src\injector.rs` at 0x1579714, context: `Injector not found. Turn off your antivirus and rest...`. So an injector module exists in the Rust code; its body was not reached.
- `src\map.rs` at 0x16e19a5, context: `phf-0.13.1\src\map.rs`. A third-party crate, not a manual-map module.
- `Potassium.dll` at 0x156b5a1 alongside `Potassium.exe`, `Decompiler.exe`, `https://files.potassium.pro/`. The embedded DLL is the runtime payload.

## Reading

- The outer exe is a launcher/UI (Rust, Tauri-style strings). Its import set holds no remote-write, no remote-thread, and no LDR-walk primitive.
- Its only module-load primitives are LoadLibrary* and GetProcAddress. Those are the shim-hijack family, which the rule says must leave an LDR entry. So the injector that loads the payload into the host is either (a) not in this exe, or (b) resolves its APIs dynamically (GetProcAddress with hashed names, or the XOR-C4 IAT noted in MEMORY). Dynamic resolution would hide VirtualAllocEx/WriteProcessMemory from the import table, so the absence of those imports does not prove a manual map.
- No LDR-field offsets (+0x00/+0x10/+0x20/+0x30/+0x60/+0x80) were confirmed. The disp-scan step needs disasm, which was not available.

## Not done (blocked)

- Ghidra provider: `search_bytes` and `search_strings` returned `resource_constraint` (response over 10 MiB) or ran against `Potassium.dll` (sha e3a33383...) instead of the exe. `list_documents` also failed on the response size. Result: no xref, no disasm, no `injector.rs` body walk.
- Steps 3, 4, 6 (LDR displacement scan, RemoveEntryList with disasm, LoadLibrary+image-overwrite sequence) not verified.
- Next: open `Potassium.dll` (embedded payload) and walk the `injector.rs` / `map.rs` strings' xrefs there, or raise REA response budget (restart needed) and re-run search_bytes.

## Phase C implication (CorvusExec `corvus_external` injector)

Potassium's outer launcher does not do the PEB unlink itself. Do not copy an unlink step from it on this evidence. If CorvusExec's injector uses LoadLibrary-based shim-hijack, it leaves an LDR entry, so it needs an explicit unlink. If it uses manual map, no unlink is needed. Decide after the Potassium.dll walk above.
