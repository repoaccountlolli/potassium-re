# gap-02: PEB unlink verdict, outer Potassium.exe

Status: UNVERIFIED verdict. Not found at rest via fallback. REA unusable for this target this session.

## Target

- Path: `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe`
- SHA256: `f598bb944f5b83171dddd29e2633c1be0e37c9e9b1ae7d22d41d4843897259d1` (28,502,528 bytes), matches brief.
- PE: machine 0x8664, PE32+, characteristics 0x22 (EXE, not DLL), ImageBase 0x140000000, 6 sections (.text, .rdata, .data, .pdata, .rsrc, .reloc). Read with python struct, this session.
- Imports (pefile 2024.8.26, this session): 28 DLLs, 517 named imports, imphash `f74d89b5b630e867387f7f9e4c5b1454`.
- Import absence (pefile, this session): VirtualAlloc, VirtualAllocEx, WriteProcessMemory, NtMapViewOfSection, NtAllocateVirtualMemory, RtlCopyMemory, RemoveEntryList, CreateRemoteThread all absent. Present: OpenProcess, GetProcAddress, LoadLibraryA.
- ntdll.dll imports (REA inspect_pe_imports on exe, this session): RtlGetVersion, NtCreateNamedPipeFile, NtWriteFile, RtlNtStatusToDosError, NtOpenFile, NtDeviceIoControlFile, NtCancelIoFileEx, NtCreateFile, NtReadFile. No Ldr*, no Nt*Virtual*, no Nt*Section*.

## Byte scan of outer exe (python, file bytes, this session)

Section-to-VA mapping: VA = 0x140000000 + section VA + (file offset - section raw ptr).

| Pattern | Hits in exe |
|---|---|
| `48 8B 01 48 8B 51 08 48 89 02 48 89 48 08` (classic RemoveEntryList) | 0 |
| `48 8B 41 08 48 8B 09 48 89 41 08 48 89 01` (rcx/rdx variant) | 0 |
| `65 48 8B 04 25 60 00 00 00` (mov rax, gs:[0x60], PEB) | 0 |
| `48 8B 41 10` (read +0x10, InMemoryOrderLinks shape) | 1111 |
| `48 8B 41 20` (read +0x20, InInitializationOrderLinks shape) | 732 |

Read of the two generic `mov reg,[rcx+0x10]` / `+0x20` shapes is not evidence of a PEB walk. These bytes are common in any code. Not attributed to any list without a context read.

Zero PEB access. Without `gs:[0x60]`, the exe never obtains the PEB by the standard path, so it cannot walk or unlink LDR lists at all.

## String / symbol search (python, both ASCII and UTF-16LE, this session)

Zero hits for: InLoadOrderModuleList, InMemoryOrderModuleList, InInitializationOrderModuleList, LDR_DATA_TABLE_ENTRY, RemoveEntryList, NtMapViewOfSection, DllBase, BaseDllName, InMemoryOrderLinks, NtUnmapViewOfSection, LdrpInsertModule, RtlCopyMemory, VirtualAllocEx, WriteProcessMemory, NtAllocateVirtualMemory.

Caveat: binary is stripped Rust. Absence of symbol strings is weak evidence, not proof.

## Verdict

**UNVERIFIED: not found at rest via fallback.**

- (a) unlink-present: NOT shown. No classic unlink bytes, no variant, no PEB access in the outer exe.
- (b) unlink-absent: NOT proven. Exact-pattern search misses any reordered or register-renamed unlink. Only the classic and one variant were searched.
- (c) never-linked / map-without-load: NOT shown. No VirtualAlloc/VirtualAllocEx/WriteProcessMemory/NtMapViewOfSection import. Injection API surface is not visible in the import table, so the actual mapping API is unidentified (could be resolved via GetProcAddress, which is imported).

Working read: the outer exe does not itself carry a PEB unlink or manual-map path that this scan can find. The injector is an EXE; the module that would sit in Roblox's LDR is Potassium.dll (inner payload). The unlink, if it exists, is most likely on the payload side, not here. Not verified.

## REA attribution failure (do not reuse)

- First `open_binary` of the exe succeeded (sha matches), but later `search_bytes` results reported `subject.name = Potassium.dll`, `local_path = ...\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll`, sha `e3a33383...`, base 0x180000000. That is the inner DLL, not the exe.
- Those DLL hits (e.g. `65 48 8B 04 25 60 00 00 00` x18 in `.text`, first at 0x18022b681) are **unattributed to the exe** and must not be cited as exe VAs.
- Re-open after close still bound to the DLL session or returned `target_unavailable`. Subsequent `search_bytes`/`search_strings` returned `resource_constraint` (response over 10 MiB) or `No app is open`.
- Coordinator notice: REA confirmed broken across outer-EXE forks. Stopped REA retries.

## Next (not done here)

- Run the same byte scan on `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll` (sha e3a33383...) with pefile + capstone, looking for PEB access and unlink shapes. That is the payload, where the LDR entry would exist.
- Disasm (capstone) of any `gs:[0x60]` sites in the DLL, to see whether they reach `InLoadOrderModuleList` (+0x10 / +0x20 offsets from Ldr). Must be read, not guessed.
- Widen the unlink search: wildcard `48 8B ?? ?? 48 8B ?? 08 48 89 ?? ?? 48 89 ?? 08` in exe and DLL, then read each hit.
