# Sweep C: Decompiler.exe RE pass (2026-11-30)

## 0. Scope and tooling caveat

- Target: `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\bin\Decompiler.exe`
- SHA256: `eb9cdc2394b3a807de2edb19d7dc1b8115227e4bc5686a93cd9f712de5b4952f`
- Size: 2,788,352 bytes (checked with Get-FileHash and Get-Item this session).
- The REA `open_binary` call reported the right SHA. The REA `binary_overview` for that session reported subject `Potassium.dll`, SHA `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233`, `.text` 0x180001000-0x1803eae00 (4.1 MB), 7514 procedures. That is not this file (its `.text` is 0x1F5611 bytes, image base 0x140000000). The REA session was bound to the wrong document, so no REA output from it is used here.
- `inspect_binary_layout` and `close_binary` each hung for 1800 s with no response. REA is not usable in this session. Steps 2, 3, 4, 5, 6, 7, 8, 10, 11 and 13 were done with pefile (Python 3.12, pefile 2024.8.26) and capstone 5.0.7 over the file bytes. The binary was not executed.
- Items that REA would have supplied and that are NOT done here: Ghidra procedure list, decompiled pseudo-code for classification beyond string-ref evidence, `procedure_callees`. These are marked where they matter.

Raw outputs live in `C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\dec\` (`pe_dump.py`, `strs.py`, `all_strings.tsv` with 23,846 strings, `pdata.py`, `classify.py`).

## 1. Headline findings

- It is a Rust program (nightly toolchain, rustc `e370b60cf2b0d3e4b55923ec1558c5b5f8970cfb`) that embeds a C++ HTTP server (cpp-httplib). It is not a CLI tool. It is a local HTTP sidecar exposing `POST /decompile` on `127.0.0.1`.
- Crate of record is `luau-lifter` (path leaks `luau-lifter\src\lib.rs`, `lifter.rs`, `deserializer\{bytecode,constant,chunk,function}.rs`). It parses Luau bytecode and emits a source-level AST.
- Standalone. No Potassium imports, no `Potassium` string anywhere in the file, no delay-load table, no export table.
- No Luau C++ API bindings. Zero hits for `Luau::`, `lua_`, `luaV`, `luau_` (case-insensitive) in the string dump.
- Unsigned. Security data directory is empty (VA 0, size 0). No Authenticode.
- No CLI usage text, no `--help`, no `USAGE:`. The only interface strings are the route and the httplib env names. The listen port source was not found in strings.

## 2. PE header and sections (pefile)

- Machine `0x8664` (x86-64). Characteristics `0x22` (EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE). Subsystem 3 (console).
- ImageBase `0x140000000`. EntryPoint RVA `0x1E2570`. SizeOfImage `0x2B4000`. DllCharacteristics `0x8160` = TERMINAL_SERVER_AWARE (0x8000) | NX_COMPAT (0x0100) | DYNAMIC_BASE (0x0040) | HIGH_ENTROPY_VA (0x0020). GUARD_CF (0x4000) not set.
- Linker version 14.51 (MSVC toolchain link). OS version 6.0.
- TimeDateStamp `1792679600` = 2026-10-22 14:33:20 UTC (header value, not verified against a build log).
- TLS directory present. Load-config directory present.

| Section | VA | VirtSize | RawPtr | RawSize | Entropy | Characteristics |
|---|---|---|---|---|---|---|
| .text | 0x1000 | 0x1F5611 | 0x400 | 0x1F5800 | 6.314 | 0x60000020 (CODE, EXEC, READ) |
| .rdata | 0x1F7000 | 0x86BD8 | 0x1F5C00 | 0x86C00 | 5.518 | 0x40000040 |
| .data | 0x27E000 | 0x164C1 | 0x27C800 | 0xF000 | 3.612 | 0xC0000040 (RW) |
| .pdata | 0x295000 | 0x1B7A4 | 0x28B800 | 0x1B800 | 6.295 | 0x40000040 |
| .rsrc | 0x2B1000 | 0x1E0 | 0x2A7000 | 0x200 | 4.718 | 0x40000040 |
| .reloc | 0x2B2000 | 0x1914 | 0x2A7200 | 0x1A00 | 5.361 | 0x42000040 |

- No overlay (`get_overlay_data_start_offset` = None).
- `.text` entropy 6.3 with no packer sections. Not packed.

## 3. Imports (pefile, full table)

Total 210 named imports across 21 DLL descriptors. IAT slots: 210. No delay-load imports. The standard import table yields IMPHASH `e285285489235ae7dcadf4db9c65ed08`.

Note the first-level DLL set is MSVC/UCRT plus Winsock, not Rust-std-only. The MSVCP140 block is C++ standard library (locale, streambuf, ostream, `_Lockit`, `std::` exceptions) and matches cpp-httplib's `std::` use.

**api-ms-win-core-synch-l1-2-0.dll (3):** WakeByAddressAll, WakeByAddressSingle, WaitOnAddress

**bcryptprimitives.dll (1):** ProcessPrng

**KERNEL32.dll (64):** GetSystemTimeAsFileTime, GetFileSizeEx, CreateFile2, UnmapViewOfFile, MultiByteToWideChar, CloseHandle, CreateFileMappingFromApp, MapViewOfFileFromApp, GetStdHandle, GetEnvironmentVariableA, WriteFile, GetLastError, QueryPerformanceCounter, QueryPerformanceFrequency, InitializeSRWLock, ReleaseSRWLockExclusive, AcquireSRWLockExclusive, Sleep, GetProcessTimes, GetCurrentProcess, SwitchToThread, TlsAlloc, TlsSetValue, TlsFree, GetCurrentProcessorNumber, GetSystemInfo, VirtualAlloc, VirtualFree, VirtualQuery, FreeLibrary, GetModuleHandleExA, GetProcAddress, LoadLibraryA, WriteConsoleA, GetConsoleScreenBufferInfo, WaitForSingleObject, SetLastError, GetCurrentThreadId, GetProcessHeap, HeapFree, HeapReAlloc, CreateThread, GetCurrentProcessId, InitializeSListHead, RtlCaptureContext, RtlLookupFunctionEntry, RtlVirtualUnwind, SetThreadStackGuarantee, GetCurrentThread, GetCurrentDirectoryW, GetEnvironmentVariableW, lstrlenW, WideCharToMultiByte, WaitForSingleObjectEx, CreateMutexA, ReleaseMutex, HeapAlloc, WriteConsoleW, GetConsoleMode, GetConsoleOutputCP, GetModuleHandleW, FormatMessageW, GetModuleHandleA, SetUnhandledExceptionFilter

**ADVAPI32.dll (3):** LookupPrivilegeValueA, OpenProcessToken, AdjustTokenPrivileges

**WS2_32.dll (19):** getsockname, send, socket, ntohs, WSAStartup, getaddrinfo, WSASocketW, WSAAccept, listen, shutdown, closesocket, bind, WSACleanup, getpeername, recv, WSAPoll, freeaddrinfo, getnameinfo, setsockopt

**MSVCP140.dll (59):** C++ std mangled names. Locale and facet (`_Locinfo`, `facet`, `ctype<char>`, `collate<char>`), iostream (`basic_ostream<char>`, `basic_streambuf<char>` virtuals), `_Lockit`, `_Mtx_*`, `_Cnd_*`, `_Thrd_*`, `_Query_perf_*`, `__ExceptionPtr*`, `_Throw_Cpp_error`, `_Xbad_alloc`, `_Xinvalid_argument`, `_Xout_of_range`, `_Xlength_error`, `_Xregex_error`, `_Xbad_function_call`, `_Random_device`, `_Strxfrm`, `_Strcoll`, `__crtLCMapStringA`, `_Thrd_hardware_concurrency`. Full per-name list: the MSVCP140 block of `pe_dump.py` output (scratchpad `dec` dir).

**VCRUNTIME140_1.dll (1):** __CxxFrameHandler4

**VCRUNTIME140.dll (15):** __C_specific_handler, __current_exception_context, __current_exception, _CxxThrowException, memmove, memcmp, memcpy, memset, __CxxFrameHandler3, __RTtypeid, strchr, __std_terminate, __std_type_info_compare, __std_exception_copy, __std_exception_destroy

**api-ms-win-crt-heap-l1-1-0.dll (5):** malloc, _callnewh, free, _set_new_mode, realloc

**api-ms-win-crt-runtime-l1-1-0.dll (20):** _seh_filter_exe, _get_initial_narrow_environment, _initterm, _initterm_e, exit, _exit, _cexit, __p___argc, __p___argv, _c_exit, _register_thread_local_exe_atexit_callback, _crt_atexit, _register_onexit_function, _initialize_onexit_table, _initialize_narrow_environment, _configure_narrow_argv, terminate, _errno, _beginthreadex, _set_app_type

**api-ms-win-crt-filesystem-l1-1-0.dll (1):** _wstat64i32

**api-ms-win-crt-convert-l1-1-0.dll (4):** strtol, strtoll, strtoull, strtoul

**api-ms-win-crt-string-l1-1-0.dll (4):** strlen, isdigit, isalnum, strncmp

**api-ms-win-crt-stdio-l1-1-0.dll (4):** fputs, _set_fmode, __p__commode, __acrt_iob_func

**api-ms-win-crt-locale-l1-1-0.dll (3):** ___lc_locale_name_func, _configthreadlocale, ___lc_collate_cp_func

**api-ms-win-crt-math-l1-1-0.dll (2):** __setusermatherr, ceilf

**ntdll.dll (2):** NtWriteFile, RtlNtStatusToDosError

Import-level read:
- The strtol/strtoll/strtoul family plus `_wstat64i32` suggests argv or env parsing for a numeric option (port or limit). Not confirmed by strings (see section 6).
- `LoadLibraryA` and `GetProcAddress` are imported. The strings near them are only system DLL names (kernelbase, ntdll, kernel32, psapi, bcrypt, dbghelp). No Potassium name. Which functions call `LoadLibraryA` was not traced (see section 11).
- `WSAPoll`, `WSAAccept`, `bind`, `listen`, `setsockopt` together with the httplib `listen_internal` strings: this is a TCP server.

## 4. Exports, resources, signature

- Exports: none (`DIRECTORY_ENTRY_EXPORT` absent). Not a DLL.
- Resources: one entry, type 24 (RT_MANIFEST), id 1, language 1033, RVA `0x2B1060`, size 381. Manifest text (read from the resource):
  - `manifestVersion='1.0'`, `requestedExecutionLevel level='asInvoker' uiAccess='false'`.
  - No version info resource (`FileInfo` absent). No icon group. No version strings to read.
- Certificates: none. Security directory VA 0, size 0. Unsigned.

## 5. Rust crate inventory

Local crates (paths captured as `<crate>\src\...`, no version info): `luau-lifter` (lib.rs, lifter.rs, deserializer/bytecode.rs, deserializer/constant.rs, deserializer/chunk.rs, deserializer/function.rs), `restructure` (src/loop.rs), `ast` (inline_locals.rs, for.rs). The `ast` and `restructure` prefixes are not captured, so their repo layout is not verified.

Registry crates (path leak `C:\Users\Admin\.cargo\registry\src\index.crates.io-...`, versions from path):
- indexmap 1.9.3
- fixedbitset 0.4.2
- rayon-core 1.12.1
- nom 7.1.3
- parking_lot_core 0.9.10
- crossbeam-deque 0.8.5, crossbeam-epoch 0.9.18
- hashbrown 0.12.3
- itertools 0.10.5
- rangemap 1.5.1
- array_tool 1.0.3
- rustc-demangle 0.1.27 (path `\rust\deps\rustc-demangle-0.1.27`)

Git crate: `petgraph` at `C:\Users\Admin\.cargo\git\checkouts\petgraph-bc42af275ab24ff5\b40d963` (dominators.rs, graph_impl/mod.rs, stable_graph/mod.rs).

Toolchain: `nightly-x86_64-pc-windows-msvc`, rustc commit `e370b60cf2b0d3e4b55923ec1558c5b5f8970cfb` (41 hits on the rustlib path, 43 on the `/rustc/<hash>/` path).

Not Rust but in the binary: cpp-httplib (C++ header-only HTTP server). Evidence: `--cpp-httplib-multipart-data-` (21AC78), `Server@httplib@@` lambda names (`listen_internal`, RTTI strings at 0x285xxx-0x28Axxx), `EXCEPTION_WHAT`, `REMOTE_PORT`, `LOCAL_PORT`, `multipart/form-data`, `Keep-Alive`, `timeout=`, `, max=`, MIME table (text/css, image/png, application/pdf, ...). Compiled as C++ via MSVC.

## 6. CLI / interface

- No `--help`, `-h`, `USAGE:`, `--output`, `--input`, `-o`, `-i` strings found.
- The only HTTP route string: `/decompile` (RVA of string at file offset 0x21AF20). Bound host: `127.0.0.1` (string at 0x21AF30).
- Request body/response strings present: `multipart/form-data` (21AD00 area), `application/octet-stream`, `Content-Type: `, `Content-Range: `, `Location`, `Referer`, `HTTP/1.1`, `HTTP/1.0`.
- Error strings in response path: `-- Decompilation failed: ` (0x1F658E), `failed to decompile: function too large to decompile (` (0x1F66E8), `failed to decompile: ` (0x202EF0), `Decompilation failed` (0x1F8DD0), `Unsupported bytecode version: ` (0x1FBFC9), `unsupported types version` (0x20E6FE), `Parsing requires more data` (0x1FBBE0+), `Unknown Source of Error` (in the error-path function, see section 7).
- Port source: not found. No `--port`, no `PORT=`, no env var name other than the httplib REMOTE_PORT/LOCAL_PORT (those are httplib's own request-info field names, not a config key). `strtol`/`strtoull` imports exist but the strings `invalid stoll argument` (0x21A3A8) and `stoll argument out of range` (0x21A3C0) are Rust/httplib parse messages, not config keys. Port selection mechanism: NOT VERIFIED.
- Input format: Luau bytecode bytes posted as a body (inferred from `application/octet-stream` and `luau-lifter\src\deserializer\chunk.rs` error `unsupported types version`). Exact request framing not traced.

## 7. Procedure count and classified major procedures

Procedure count (REA `list_procedures` unavailable): 9,379 `RUNTIME_FUNCTION` entries in `.pdata` with nonzero begin RVA. All begin RVAs unique. Sum of body bytes from the unwind table: 1,955,530. This is an upper bound from unwind records, not a Ghidra count.

Largest 6 by unwind-range size (classification from rip-relative `lea` string references via capstone; call-target resolution gave zero indirect IAT calls for these, so callee lists are not reported):

| # | Start | Size (B) | String evidence | Class |
|---|---|---|---|---|
| F1 | 0x140062840 | 39,596 | `luau-lifter\src\lib.rs`, `failed to decompile: `, `Unknown Source of Error`, `descendantchild` | Top-level lift/decompile driver and error path. Largest function. |
| F2 | 0x1400CBC10 | 30,489 | `petgraph ... algo\dominators.rs`, `Edge`, `nextnode`, dominator comment | Dominator tree computation (petgraph, Cooper et al.). CFG analysis. |
| F3 | 0x1400B4920 | 22,560 | `assertion failed: body != header`, `restructure\src\loop.rs` | Loop restructuring (`restructure` crate). |
| F4 | 0x1400981A0 | 17,456 | `Break`, `Repeat`, `Global`, `ast::RValue::MethodCall`, `Pa` (format) | AST emission / statement-kind matching (ast crate). |
| F5 | 0x1400881F0 | 13,691 | no string refs | UNCLASSIFIED (needs decompile; not available). |
| F6 | 0x1400A2DD0 | 13,313 | no string refs | UNCLASSIFIED (needs decompile; not available). |

F1 is the largest function and holds the `failed to decompile:` string, so it is the likely decompile driver. Inferred from string refs only; whether it is the HTTP handler or a library entry was not determined without the call graph.

## 8. Is it standalone or linked to Potassium.dll?

Standalone. Checks:
- No import from any DLL other than system/CRT/MSVCP/Winsock/ntdll. No `Potassium.dll` import.
- No string `Potassium` (case-insensitive) anywhere in the 23,846-string dump.
- No delay-load table. No export table.
- `LoadLibraryA` is imported, but only the system DLL names above are present as strings near it. Dynamic loading of Potassium is not evidenced.

## 9. Luau C++ API bindings

None. Zero hits for `Luau::`, `lua_*`, `luaV*`, `luau_*`, `LUA_*`, `Lua ` (case-insensitive) outside the Rust path/panic strings. The Luau-related strings are Rust identifiers and messages only:
- Opcode names used in Rust `matches!`/assert text: `OpCode::LOP_NOP`, `OpCode::LOP_FORGLOOP` (0x201CE3, 0x201FEA).
- Pattern text: `Instruction::AD { op_code: ... }`, `Call`, `NumericFor`, `Vector`, `arguments`.
- Lexer/parser messages: `Unsupported bytecode version: `, `unsupported types version`.

## 10. Summary against the required list

- Full IAT table: section 3 (210 imports, 21 DLL descriptors).
- Signature: unsigned (no security directory). Section 4.
- Rust crate inventory: section 5.
- CLI usage shape: no `--help` text. Interface is `POST /decompile` on `127.0.0.1`, port selection NOT VERIFIED. Section 6.
- Procedure count and 3-5 classified procedures: 9,379 unwind entries. F1-F4 classified, F5-F6 unclassified. Section 7.
- Standalone vs linked to Potassium.dll: standalone. Section 8.
- Luau C++ API bindings: none. Section 9.

## 11. Gaps and what was NOT done

- REA disabled in-session (open_binary bound the wrong document, then two calls hung 1800 s). Re-run steps 2-8 (`inspect_binary_layout`, `list_procedures`, `procedure_pseudo_code`) once REA is restarted, opening Decompiler.exe fresh.
- Port selection and request framing for `/decompile`: find the `listen`/`bind` caller and the handler in REA `procedure_callers` on the `listen_internal` lambdas (0x285xxx RTTI), or from the decompile of F1.
- F5 and F6 unclassified.
- `LoadLibraryA` callers not traced.
- `ast` and `restructure` crate versions and repo paths not captured (path prefixes absent in the strings).
- `TimeDateStamp` `1792679600` is a header value; not checked against any other build artifact.
- The task premise said "Rust luau-lifter sidecar invoked by outer Potassium.exe". The Rust/luau-lifter part is confirmed. Invocation by Potassium.exe is not confirmed here (no Potassium strings in this file; the caller side lives in Potassium.exe and was not opened).

Written by Haiku 5.5 sweep C. Not verified: anything marked NOT VERIFIED above.
