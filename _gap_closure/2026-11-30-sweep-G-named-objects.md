# Sweep G: named kernel objects and IPC surface (Potassium.dll + outer Potassium.exe)

Date: 2026-11-30. Scope: catalog named kernel objects and loopback/WebSocket markers in both binaries.
Method: REA (Ghidra 12.1.4) for the DLL, plus a direct byte scan (python + pefile) for both binaries. REA was unstable this session (stalls, "No app is open" after a timeout, and oversize responses), so the exe was scanned from bytes, not through REA. Both binaries closed in REA (`close_binary` returned null). Nothing was executed.

## Binaries

| file | size | sha256 / imphash | notes |
|---|---|---|---|
| `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll` | 10,548,736 | sha256 `e3a33383...ad22233`; imphash not computed (import table unreadable) | x86_64, sections .text/.rdata/.data/.pdata/.rsrc/.reloc |
| `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe` | 28,502,528 | imphash `f74d89b5b630e867387f7f9e4c5b1454` (pefile) | Rust/Tauri app (see below) |

## Section 1: DLL (Potassium.dll)

### 1a. Import table: unreadable
REA `inspect_pe_imports` (max_dlls 1024, max_functions 262144): 817 import descriptors, **0 named DLLs, 0 named functions**. Provider issues: 1635, with codes `name_unreadable` and `thunk_unreadable`, e.g. location `0xc4896e0e`: "Virtual address or string range is not file mapped". Descriptor RVAs are 0xC4xxxxxx, far outside the file. The image declares a corrupt or encoded IAT, consistent with the XOR-C4 IAT already recorded in the master index. Full JSON: `C:\Users\dasti\.claude\projects\C--Users-dasti-Desktop-CorvusExec--claude-worktrees-multilayer-bypass-4bc5e0\b51beb3a-1a4c-47e8-bb02-b599fd089418\tool-results\mcp-rea-inspect_pe_imports-1796022736675-xzjmm4.txt`.

Consequence: **no static API evidence for CreateNamedPipe / CreateMutex / CreateEvent / CreateFileMapping / WSAStartup in the DLL.** The step-8 check cannot be completed for the DLL.

### 1b. String sweep (REA `search_strings` literal, case-insensitive `pipe`): 0 rows
Byte scan of the DLL (ASCII and UTF-16LE) for every marker: `\\.\pipe\`, `\\?\pipe\`, `Global\`, `Local\`, `Session\`, `ws://`, `wss://`, `127.0.0.1:`, `localhost:`, `0.0.0.0:`, `tauri-ipc-`, `tauri_ipc`, `_shm`, `SharedMemory`, `_Mapping`, plus API names `CreateNamedPipe`, `ConnectNamedPipe`, `CreateMutex`, `OpenMutex`, `CreateEvent`, `OpenEvent`, `CreateFileMapping`, `OpenFileMapping`, `MapViewOfFile`, `WSAStartup`, `WSASocket`, `connect`, `CreateFileW`, `WaitForSingleObject`: **zero hits for all of them.**

Reading: the DLL has no plaintext IPC markers. Its strings and IAT are encrypted (already established for this build). A zero count here proves nothing about the DLL's runtime behavior. It only shows the marker is not visible as plaintext.

## Section 2: outer exe (Potassium.exe)

### 2a. Import table (pefile, readable)
Relevant imports only (full table ~260 functions across 25 DLLs):

| DLL | IPC-relevant functions |
|---|---|
| ntdll.dll | `NtCreateNamedPipeFile`, `NtCreateFile`, `NtReadFile`, `NtWriteFile` |
| kernel32.dll | `CreateMutexA`, `CreateMutexW`, `OpenMutexW`, `ReleaseMutex`, `CreateEventW`, `CreateFileW`, `ReadFile`, `WriteFile`, `ReadFileEx`, `WriteFileEx`, `SetNamedPipeHandleState`, `WaitForSingleObject`, `WaitForSingleObjectEx`, `WaitForMultipleObjects`, `DuplicateHandle`, `CreateJobObjectW`, `AssignProcessToJobObject`, `CreateWaitableTimerExW` |
| api-ms-win-core-synch-l1-2-0.dll | `WaitOnAddress` |
| ws2_32.dll | `WSAStartup`, `WSASocketW`, `bind`, `listen`, `connect`, `WSASend`, `WSAIoctl`, `ioctlsocket`, `closesocket`, `WSAGetLastError`, `WSACleanup` |
| ADVAPI32.dll | `EventRegister`, `EventWriteTransfer`, `EventSetInformation`, `EventUnregister` (ETW, not IPC) |

Not imported: `CreateNamedPipeW` / `CreateNamedPipeA` / `ConnectNamedPipe`, `CreateFileMappingW/A`, `OpenFileMappingW/A`, `MapViewOfFile`. Shared memory via file-mapping is **not** imported by the exe. The exe does have `NtCreateNamedPipeFile` (ntdll), which can make a named pipe without the Win32 API. Its one caller is not yet identified (see 2c).

### 2b. Named-object strings (byte scan, ASCII and UTF-16LE)

| marker | hits in exe | context (verbatim, ASCII) | classification |
|---|---|---|---|
| `\\.\pipe\` / `\\?\pipe\` | 0 | n/a | no named-pipe path literal |
| `Global\` | 0 | n/a | none |
| `Local\` | 1 at `0x172B868` | `Local\RustBacktraceMutex` (in `.rdata`) | **Rust std internal** (backtrace lock). Not Potassium IPC. |
| `ws://`, `wss://` | 0 | n/a | no WebSocket URI in exe |
| `tauri-ipc-`, `tauri_ipc` | 0 | n/a | no Tauri IPC pipe name |
| `_shm`, `SharedMemory`, `_Mapping` | 0 | n/a | no shared-memory name |
| `127.0.0.1:` | 6 (see 2c) | `127.0.0.1:8224` near `src\ws.rs` at `0x1573999`, `0x1580350`; `127.0.0.1:34254` near `[crates]\...\mio` at `0x16D9988`; `127.0.0.1:0` near `...\net.rs` at `0x16DB168` | **mostly Rust std / crate source-path noise.** The `127.0.0.1:8224` string sits next to a `src\ws.rs` path, so it may be a real constant, but its consumer is not verified. |
| `localhost:` | 2 at `0x15B3C04`, `0x15F6701` | `http://localhost:1420/` after `pot.potassium-tauri` and `index.html` | **Tauri dev-server URL** (port 1420). Dev config, not a runtime IPC channel. |
| `http://127.0.0.1/mcp`, `http://localhost` | near `0x15F670E` | `localhost:...127.0.0.1:..http://localhost http://127.0.0.1/mcp` | an MCP-shaped endpoint literal, unverified consumer. Only HTTP-shaped, no WebSocket. |

### 2c. Verdict on the exe's loopback literals
Not verified: whether `127.0.0.1:8224` or `/mcp` is ever used at runtime. Both need xref work (REA was down) before they can be called live channels.

## Section 3: Verdicts

1. **Named pipes for outer <-> DLL IPC?** Not shown. The exe has no `\\.\pipe\` literal and no `Global\`/`Local\` pipe name, and imports no `CreateNamedPipe`/`ConnectNamedPipe`. It does import `NtCreateNamedPipeFile`, which could create a nameless or runtime-built pipe, but no caller or name has been identified. The DLL shows nothing (encrypted). **Unproven, not excluded.**
2. **Shared memory (file-mapping)?** Not supported. No `CreateFileMapping`/`OpenFileMapping`/`MapViewOfFile` import in the exe, and no `_shm`/`SharedMemory`/`_Mapping` string in either binary.
3. **TCP loopback?** Partially. The exe imports the full Winsock set (`WSAStartup`, `WSASocketW`, `bind`, `listen`, `connect`) and has `127.0.0.1` / `localhost` literals. The strongest literal, `localhost:1420`, is the Tauri dev server, and the `127.0.0.1:8224` constant is unattributed. **Possible; not yet tied to a runtime call site.**
4. **WebSocket?** No. Zero `ws://` / `wss://` in either binary. The `src\ws.rs` path string is a source-file name, not a URI.
5. **Mutex / event objects?** Imported (`CreateMutexW`, `OpenMutexW`, `CreateEventW`, `WaitOnAddress`), but the only named mutex string is the Rust std `RustBacktraceMutex`. No Potassium-named object found. **Present as API, unnamed.**

## Section 4: IPC architecture (as far as the evidence goes)

```
Potassium.exe (Tauri/Rust, host GUI + injector, 28.5 MB)
  - Winsock imported: socket/bind/listen/connect possible on 127.0.0.1 (unattributed port 8224?)
  - NtCreateNamedPipeFile imported: possible nameless or runtime-named pipe (unattributed)
  - CreateMutexW/CreateEventW/OpenMutexW imported: unnamed in the byte scan
  - Tauri dev URL literal http://localhost:1420/ (dev config only)
        |
        |  channel between outer and DLL: NOT identified
        |  (no pipe name, no shared-memory name, no WebSocket URI in either binary)
        v
Potassium.dll (injected, 10.5 MB)
  - import table unreadable (817 bogus descriptors, 0 names): IAT encrypted
  - no plaintext IPC marker of any kind
```

Open question: how the DLL reports back to the exe. The likely candidates are the exe's Winsock and NtCreateNamedPipeFile imports, but neither is linked to a DLL-side call site. Closing this needs the DLL's decrypted strings or runtime capture, not static grep.

## Section 5: Gaps and next steps

- REA was intermittently unavailable this session (timeouts, "No app is open" after a hung open, and oversized `search_strings` error payloads, retained as ev_f7c04305... and ev_d63acbf8...). Re-run the xref steps (step 7 of the brief: `resolve_containing_procedure` on the `127.0.0.1:8224` and `NtCreateNamedPipeFile` call sites) once REA is healthy.
- Resolve the `NtCreateNamedPipeFile` and `ws2_32 connect` call sites in the exe to decide whether they serve the DLL channel.
- DLL side stays blocked on the XOR-C4 decode (gap list item 1).
- Not verified this session: the exact runtime use of `8224`, `34254`, and `/mcp`.

## Byte-cite index

- Exe: `Local\RustBacktraceMutex` at `0x172B868`; `localhost:1420` context at `0x15B3C04`; `127.0.0.1:8224` at `0x1573999`; `127.0.0.1:34254` at `0x16D9988`; `127.0.0.1` `/mcp` context at `0x15F670E`.
- Exe `.rdata` import name block around `0x1A29950`-`0x1A2A7DA`; sections: `.text` va `0x1000`, `.rdata` va `0xEA1000`, `.data` va `0x1A2E000`.
- DLL: sections `.text` va `0x1000`, `.rdata` va `0x3EB000`, `.data` va `0x4DE000`; import descriptor issues at `0xC4896E0E`, `0xC48960C4`.
- Scratch script: `C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\sweepG.py` and `...\ctx.py`.
