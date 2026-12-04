---
fork: F207
topic: loader.exe consolidated RE
status: COMPLETE
binary: C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe
sha256: f598bb944f5b83171dddd29e2633c1be0e37c9e9b1ae7d22d41d4843897259d1
bytes: 28,502,528
imphash: f74d89b5b630e867387f7f9e4c5b1454
install-dir-note: directive candidate `CorvusExec\OpXOyuApWKTlFzrV\bin\loader.exe` absent; sibling-of-Potassium.dll install root is `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\`, and the only .exe at root is `Potassium.exe` (= "loader.exe" per F172-F175 convention).
final: 2026-11-29-F207-loader-full.md (complete, byte-cited)
---

- COMPLETE. Full consolidated RE written to `2026-11-29-F207-loader-full.md`.
- Binary = Potassium.exe (28.5 MB Rust+Tauri 2.11.2 + wry + Monaco GUI desktop editor), NOT an injector.
- Potassium.exe has ZERO injection primitives: no WriteProcessMemory / VirtualAllocEx / CreateRemoteThread / NtWriteVirtualMemory / NtCreateThreadEx / NtMapViewOfSection / NtAllocateVirtualMemory / TpAllocWork / NtCreateSection. Zero inline NT syscall stubs in 14.6 MB of .text.
- Injection delegated to external subprocess `src\injector.rs` (Rust module name) → `CreateProcessW` spawns a separate CDN-downloaded binary; Potassium reads its exit code and raises `AttachError { kind: injectionFailed/channelMismatch, pid, installDir, message }`.
- Potassium.dll (10.5 MB) NOT embedded — `.rsrc` is 110 KB (icons + version + manifest only), no `MZ+PE` sub-image in file bytes. Downloaded from `https://files.potassium.pro/resource?file=Potassium.dll&version=...`.
- Process discovery = `CreateToolhelp32Snapshot + Process32FirstW/NextW` looking for `RobloxPlayerBeta.exe`, then `OpenProcess + QueryFullProcessImageNameW` to resolve installDir.
- UI = Edge WebView2 via `LoadLibraryExA("WebView2Loader.dll")` (sibling file), user-data dir `Potassium.exe.WebView2`, Monaco+Luau typedef bundle in `.rdata`.
- IPC with injected DLL = TCP WebSocket on 127.0.0.1:8224 (string `127.0.0.1:8224src\ws.rs`, module `src\ws.rs`); success banner `Connected to the client port. Attach should work now.`
- MCP server on `http://127.0.0.1:<port>/mcp` (module `src\mcp.rs`), Bearer-auth: `A valid Potassium MCP bearer token is required.`
- License = `POST https://api.potassium.pro/login` -> JWT `session_token`, 'Incorrect username or password', with side signal reading `HKCU\Software\Hex-Rays\IDA\History64` + `HKCU\Software\Vector 35\Binary Ninja\uirecentFiles` for RE-tool detection.
- Entry @ VA 0x140e673a0 (RVA 0xe673a0, FO 0xe667a0) = standard MSVC `__scrt_common_main_seh` -> `__chkstk` adjacent. 1 TLS cb @ 0x140b7c820 (Rust TLS destructor walker). CFG-instrumented (linker-claimed only).
- 28 imported DLLs, 517 fns. imphash f74d89b5b630e867387f7f9e4c5b1454. Manifest requireAdministrator, no SECURITY dir (unsigned), no DELAY_IMPORT.
- Caveat: REA ghidra `binary_overview` timed out at 1800s on the 28.5 MB image (one call), so §2 disasm used capstone directly against the file bytes at RVA-mapped file offsets; PE/import/cert/load-config are REA's lightweight pefile-equivalent parsers which completed cleanly.
