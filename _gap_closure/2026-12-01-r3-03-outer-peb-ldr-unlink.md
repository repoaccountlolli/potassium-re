# r3-03: outer Potassium.exe PEB / LDR unlink hunt

Verdict first: **no PEB-unlink mechanism found in outer Potassium.exe.** Round-1 Gap 2 claim re-verified: 0 `gs:[0x60]` sites, no injection or section-map primitive imports. One correction to the round-1 wording: the EXE does import LoadLibrary / GetProcAddress / GetModuleHandle, and it imports VirtualProtect (2 code refs). Gap stays open for anything resolved through hashed or runtime-decoded API names, which this scan cannot see.

Tools: pefile 2024.8.26, capstone 5.0.7 (x86-64 linear sweep over all executable sections, skipdata on). No REA. Scanner: `C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\r3_03_scan.py` (scratchpad, not in repo).

## 0. Target

- file: `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe`
- size 28502528 bytes, sha256 `f598bb944f5b83171dddd29e2633c1be0e37c9e9b1ae7d22d41d4843897259d1` (matches task)
- ImageBase 0x140000000, AddressOfEntryPoint RVA 0xe673a0, Machine 0x8664
- decoded insns across exec sections: 3,969,481; `.byte` (undecodable) 950 (0.02%)

## 1. Sections

| name | VA | VirtSize | RawSize | entropy | Characteristics |
|---|---|---|---|---|---|
| .text | 0x1000 | 0xe9f2c7 | 0xe9f400 | 6.256 | 0x60000020 |
| .rdata | 0xea1000 | 0xb8c2c0 | 0xb8c400 | 7.381 | 0x40000040 |
| .data | 0x1a2e000 | 0xb470 | 0x8c00 | 3.962 | 0xc0000040 |
| .pdata | 0x1a3a000 | 0xd1574 | 0xd1600 | 6.820 | 0x40000040 |
| .rsrc | 0x1b0c000 | 0x1bae0 | 0x1bc00 | 7.973 | 0x40000040 |
| .reloc | 0x1b28000 | 0xcfe4 | 0xd000 | 5.487 | 0x42000040 |

## 2. Imports (pefile)

- 517 import entries (regular + delay), 28 DLLs. kernel32 131, user32 121, MSVCP140 36, ws2_32 21, ntdll 9, advapi32 5+5, ole32 10, oleaut32 4, bcrypt 1, bcryptprimitives 1.
- All 517 IAT slots have at least one code reference (capstone rip-relative decode).

### 2a. LoadLibrary-family

| DLL | name | IAT VA | code refs |
|---|---|---|---|
| kernel32 | LoadLibraryExA | 0x140ea1738 | 1 |
| kernel32 | LoadLibraryW | 0x140ea1748 | 6 |
| kernel32 | LoadLibraryA | 0x140ea1788 | 8 |
| kernel32 | GetModuleHandleW | 0x140ea1a50 | 16 |
| kernel32 | GetModuleHandleA | 0x140ea1b08 | 4 |
| kernel32 | GetProcAddress | 0x140ea1b18 | 47 |
| kernel32 | LoadLibraryExW | 0x140ea1b38 | 4 |

No `LdrLoadDll`, `LdrGetProcedureAddress`, or `LdrUnloadDll` import.

### 2b. Inject / alloc / map / thread primitives

| DLL | name | IAT VA | code refs |
|---|---|---|---|
| kernel32 | VirtualProtect | 0x140ea17a0 | 2 |
| kernel32 | OpenProcess | 0x140ea1950 | 3 |
| kernel32 | TerminateProcess | 0x140ea18b0 | 2 |
| ADVAPI32 | EventSetInformation | 0x140ea1010 | 1 |

Absent from the import table: VirtualAlloc, VirtualAllocEx, WriteProcessMemory, ReadProcessMemory, CreateRemoteThread, NtCreateThreadEx, QueueUserAPC, SetWindowsHookEx, NtMapViewOfSection, NtCreateSection, CreateFileMapping, MapViewOfFile, RtlCopyMemory, RtlAddFunctionTable, RtlInsertInvertedFunctionTable, NtQuerySystemInformation.

### 2c. ntdll / Nt / Rtl imports (complete list, 15)

NtCancelIoFileEx, NtCreateFile, NtCreateNamedPipeFile, NtDeviceIoControlFile, NtOpenFile, NtReadFile, NtWriteFile, RtlCaptureContext, RtlGetVersion, RtlLookupFunctionEntry, RtlNtStatusToDosError, RtlPcToFileHeader, RtlUnwind, RtlUnwindEx, RtlVirtualUnwind.

File I/O and unwind only. None is a mapping or unlink primitive.

### 2d. Name-string search (raw file bytes)

| string | ASCII hits | UTF-16 hits |
|---|---|---|
| NtMapViewOfSection, NtCreateSection, NtCreateThreadEx, CreateRemoteThread, WriteProcessMemory, RtlAddFunctionTable, RtlInsertInvertedFunctionTable, LdrLoadDll, LdrGetProcedureAddress, LdrUnloadDll, NtQueryInformationProcess, VirtualAlloc, VirtualAllocEx, NtAllocateVirtualMemory, RemoveEntryList, InLoadOrderModuleList, InMemoryOrderModuleList, BaseDllName, InLoadOrderLinks | 0 each | 0 each |
| `Potassium.dll` | 1 (0x156b5a1) | 0 |
| `ntdll.dll` | 3 (0x16cad80, 0x16ddf54, 0x1a2922a) | 0 |

Context of `Potassium.dll` at 0x156b5a1 (raw bytes): `https://files.potassium.pro/hashes`, then `.dll\0`, `Potassium.dll`, `.exe\0`, `Potassium.exe`, `Decompi...`. This is an update or file-manifest list, not a mapping call site.

Context of `ntdll.dll` at 0x1a2922a: followed by `RtlGetVersion`, `advapi32.dll`, `CloseHandle`, `GetLastError`. A version probe, not an LDR walk.

## 3. `gs:` access counts

| base | index | disp | count (capstone) | role |
|---|---|---|---|---|
| - | - | 0x58 | 113 | TLS pointer (TEB+0x58) |
| - | - | 0x30 | 3 | TEB self (NT_TIB) |
| - | - | 0x10 | 1 | not classified |
| - | - | **0x60** | **0** | PEB |

- byte regex `65 48|4C 8B modrm 25 disp32` loads: gs:[0x60] **0**, gs:[0x30] 3, gs:[0x58] 113.
- A broader byte regex (`65 48|4C 8B`, any form) gives 208 and `65 48|4C 89` stores 153. These include misaligned decodes; not used.
- Round-1 "0 gs:[0x60] hits" **holds**.

## 4. Syscall surface

- `syscall` (0F 05): 1 hit at 0x140db195a. The three preceding decoded insns are `sgdt [rdx]`, `lsl ecx, [rdi]`, `add al, 0xf`. Not a `mov eax, SSN` stub; probably a misaligned byte in data or a jump table. Not classified.
- `int 0x2e`: 0 hits.

## 5. RemoveEntryList shape

- register-generic shape `[X+0]->a; [X+8]->b; [b]=a; [a+8]=X|b`: **0 hits**.
- raw bytes `48 8B 01 48 8B 51 08 48 89 02 48 89 48 08`: **0 hits**.
- PEB->Ldr chain candidates (`mov R,[X+0x60]` then `mov Y,[R+0x18]`): 12 hits, all **false positives** of the matcher (linear-sweep adjacency across jumps, any base register accepted). Two were read in full (8.3); both are stack-frame `[rbp+0x60]` loads. The other 10 were not read and are unclassified, not cleared.

## 6. DllBase / BaseDllName zero stores

Imm-0 stores to `[base+0x30]` or `[base+0x58]`: 217 with base `rsp`, 124 `rbp` (0x30), 77 `rbp` (0x58), and smaller counts with `r8`, `rax`, `rsi`, `rcx`, `r13`, `rdx`, `rdi`, `r15`, `rbx`, `r14`, `r9`, `r10`, `r12`. None traced to a PEB-derived pointer. Stack-frame bases dominate, so the count does not identify an LDR-entry zero.

## 7. High-entropy regions (block-256 entropy >= 7.2, run >= 1 KB)

- 92 runs in total. Only the first 25 were printed (all in `.rdata`, VA 0x140eb5100 to 0x1412e5000, length 0x400 to 0x800, region entropy 7.80 to 7.91). The section split of the other 67 was not tallied.
- No run in the first 25 is in `.text`. `.text` overall entropy is 6.256.
- These look like encrypted or compressed `.rdata` tables. Not decoded, so not confirmed as shellcode.

## 8. Disassembly windows

Windows are 48 B before and 80 B after the site, from the linear sweep. `>` marks the site.

### 8.1 TEB self reads (gs:[0x30]): 3 sites, none PEB

Site 0x140e6779d (`mov rax, gs:[0x30]`, then `mov rcx,[rax+8]`, then `lock cmpxchg` on a global):

```
0x140e67790  48 83 ec 28          sub rsp, 0x28
0x140e67794  e8 77 09 00 00       call 0x140e68110
0x140e67799  85 c0                test eax, eax
0x140e6779b  74 2c                je 0x140e677c9
> 0x140e6779d  65 48 8b 04 25 30 00 00 00  mov rax, qword ptr gs:[0x30]
0x140e677a6  48 8b 48 08          mov rcx, qword ptr [rax + 8]
0x140e677aa  33 c0                xor eax, eax
0x140e677ac  f0 48 0f b1 0d 63 1b bd 00  lock cmpxchg qword ptr [rip + 0xbd1b63], rcx
0x140e677b5  74 12                je 0x140e677c9
0x140e677b7  48 3b c8             cmp rcx, rax
0x140e677ba  74 14                je 0x140e677d0
0x140e677bc  33 c0                xor eax, eax
0x140e677be  f0 48 0f b1 0d 51 1b bd 00  lock cmpxchg qword ptr [rip + 0xbd1b51], rcx
0x140e677c7  75 ee                jne 0x140e677b7
0x140e677c9  32 c0                xor al, al
0x140e677cb  48 83 c4 28          add rsp, 0x28
0x140e677cf  c3                   ret
```

Class: TEB+0x08 read feeding a lock-cmpxchg loop on a global. Not an LDR walk.

Site 0x140e6d2d3 (range check against TEB):

```
0x140e6d2c0  48 8b 05 41 4e 03 00  mov rax, qword ptr [rip + 0x34e41]
0x140e6d2c7  48 8d 15 52 a8 ff ff  lea rdx, [rip - 0x57ae]
0x140e6d2ce  48 3b c2              cmp rax, rdx
0x140e6d2d1  74 23                 je 0x140e6d2f6
> 0x140e6d2d3  65 48 8b 04 25 30 00 00 00  mov rax, qword ptr gs:[0x30]
0x140e6d2dc  48 8b 89 98 00 00 00  mov rcx, qword ptr [rcx + 0x98]
0x140e6d2e3  48 3b 48 10           cmp rcx, qword ptr [rax + 0x10]
0x140e6d2e7  72 06                 jb 0x140e6d2ef
0x140e6d2e9  48 3b 48 08           cmp rcx, qword ptr [rax + 8]
0x140e6d2ed  76 07                 jbe 0x140e6d2f6
0x140e6d2ef  b9 0d 00 00 00       mov ecx, 0xd
0x140e6d2f4  cd 29                 int 0x29
0x140e6d2f6  c3                    ret
```

Class: compares against TEB+0x10 and TEB+0x08, the NT_TIB stack-limit / stack-base pair per the public Windows layout (not byte-verified here). Fails with `int 0x29`. Not an LDR walk.

Site 0x140e6d316: same TEB range-check family. Window bytes read only partially:

```
0x140e6d2e7  72 06                 jb 0x140e6d2ef
0x140e6d2e9  48 3b 48 08           cmp rcx, qword ptr [rax + 8]
0x140e6d2ed  76 07                 jbe 0x140e6d2f6
0x140e6d2ef  b9 0d 00 00 00        mov ecx, 0xd
0x140e6d2f4  cd 29                 int 0x29
0x140e6d2f6  c3                    ret
0x140e6d300  48 8b 05 01 4e 03 00  mov rax, qword ptr [rip + 0x34e01]
0x140e6d307  48 8b d1              mov rdx, rcx
0x140e6d30a  48 8d 0d 0f a8 ff ff  lea rcx, [rip - 0x57f1]
0x140e6d311  48 3b c1              cmp rax, rcx
0x140e6d314  74 2d                 je 0x140e6d343
> 0x140e6d316  65 48 8b 04 25 30 00 00 00  mov rax, qword ptr gs:[0x30]
0x140e6d31f  4c 8b 42 10           mov r8, qword ptr [rdx + 0x10]
```

Class: same family as site 2. Not an LDR walk.

### 8.2 PEB (gs:[0x60]): 0 sites

No window.

### 8.3 PEB->Ldr chain candidates (12 hits, 2 read)

- 0x1404d22e4: `mov rax, qword ptr [rbp + 0x60]`. Stack-frame slot, not a TEB or PEB field. False positive.
- 0x1407a2a30: `mov rcx, qword ptr [rbp + 0x60]`, after `mov qword ptr [rbp + 0x60], rdi` at 0x1407a2a2a. Stack-frame slot. False positive.

The other 10 (0x1404d240c, 0x1408042bb, 0x140850d67, 0x1409cd261, 0x1409cd3d1, 0x1409cf831, 0x1409cf9a1, 0x140bc2bdf, 0x140c9721c, 0x140cf2dc3) were not read. Unclassified, not cleared.

### 8.4 RemoveEntryList shape: 0 hits, no windows.

## 9. Verdict

**Where is PEB-unlink in outer Potassium.exe? Not found. No static PEB-unlink code is visible in this binary to this scan.**

Evidence for "not present":
- 0 `gs:[0x60]` accesses (capstone and byte regex agree).
- 0 RemoveEntryList-shape hits, 0 raw-byte hits.
- No LDR-entry zero traced to a PEB-derived base.
- No LdrLoadDll, NtMapViewOfSection, NtCreateSection, CreateRemoteThread, WriteProcessMemory, VirtualAlloc, or RtlAddFunctionTable import, and none of these names in the file.
- The only `Potassium.dll` string sits in an update / file-manifest list.

Blind spots, not cleared:
- 10 unread PEB->Ldr candidates; 67 unlisted high-entropy `.rdata` runs.
- Hashed or XOR-decoded API resolution (the round-2 XOR-C4 finding) would hide mapping calls from both imports and strings. GetProcAddress argument values were not traced (47 refs).
- The one `syscall` at 0x140db195a is unclassified.

Implication for Phase C: the outer EXE does not show the DLL-side LDR unlink. Round-2 Gap 2 stays open. Next pass: resolve the 47 GetProcAddress call sites' name arguments (including runtime-decoded names), and classify the 10 unread candidates.
