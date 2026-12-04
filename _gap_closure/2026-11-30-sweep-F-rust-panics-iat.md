# Sweep F: Rust panic trail + IAT + crate inventory, outer Potassium.exe

Date: 2026-11-30. Target: `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe`
SHA256 `f598bb944f5b83171dddd29e2633c1be0e37c9e9b1ae7d22d41d4843897259d1` (certutil, matches), 28,502,528 bytes, PE32+ x86_64.

## Method and tooling caveat
- REA `open_binary` on this target hung 1800s on retry. An earlier REA `search_strings` returned a summary bound to a different path (`...\CorvusExec\OpXOyuApWKTlFzrVin\Potassium.dll`, sha e3a33383...). That evidence was discarded. Coordinator directed REA stop.
- IAT, TLS, load-config, sections: pefile (`pefile.PE(path)`, `parse_data_directories()`). The REA import pass that completed before the hang returned identical counts and IMPHASH.
- Strings: raw byte scan of the full file (ASCII and UTF-16LE, run length 5+), 205,213 lines. Packed or undefined strings are not covered.

## Sections (pefile)
| Section | VA | VSize | Entropy |
|---|---|---|---|
| .text | 0x1000 | 0xe9f2c7 | 6.26 |
| .rdata | 0xea1000 | 0xb8c2c0 | 7.38 |
| .data | 0x1a2e000 | 0xb470 | 3.96 |
| .pdata | 0x1a3a000 | 0xd1574 | 6.82 |
| .rsrc | 0x1b0c000 | 0x1bae0 | 7.97 |
| .reloc | 0x1b28000 | 0xcfe4 | 5.49 |

## IMPORTS
- DLL rows: **28**, API rows: **517**, IMPHASH (pefile, md5): **f74d89b5b630e867387f7f9e4c5b1454**
- Delay-load: none.
- `ADVAPI32.dll` and `advapi32.dll` both appear as case-variant rows.

Full table, one section per DLL, API names in import-table order:

### bcryptprimitives.dll (1)
ProcessPrng

### advapi32.dll (5)
RegOpenKeyExW, RegGetValueW, RegEnumValueW, RegCloseKey, RegQueryValueExW

### ntdll.dll (9)
RtlGetVersion, NtCreateNamedPipeFile, NtWriteFile, RtlNtStatusToDosError, NtOpenFile, NtDeviceIoControlFile, NtCancelIoFileEx, NtCreateFile, NtReadFile

### kernel32.dll (131)
LoadLibraryExA, FormatMessageW, LoadLibraryW, HeapAlloc, lstrlenW, SetNamedPipeHandleState, GetFullPathNameW, CreateFileW, GetCurrentThreadStackLimits, FormatMessageA, LoadLibraryA, GetModuleFileNameA, FreeLibrary, VirtualProtect, SetInformationJobObject, CreateJobObjectW, SetHandleInformation, SetFileCompletionNotificationModes, GetFileAttributesW, OutputDebugStringA, OutputDebugStringW, GetModuleFileNameW, ReleaseSRWLockExclusive, AcquireSRWLockExclusive, WakeAllConditionVariable, SleepConditionVariableSRW, LCIDToLocaleName, GetUserDefaultUILanguage, GetSystemTimeAsFileTime, GetOverlappedResult, PostQueuedCompletionStatus, ReadFile, WriteFile, CancelIoEx, CreateIoCompletionPort, GetQueuedCompletionStatusEx, RtlPcToFileHeader, RaiseException, FlsAlloc, GetFileInformationByHandle, GetConsoleMode, FlsGetValue, FlsSetValue, FlsFree, GetProcessHeap, GetCurrentThreadId, GetProcessTimes, TerminateProcess, Process32NextW, Process32FirstW, CreateToolhelp32Snapshot, QueryFullProcessImageNameW, QueryPerformanceCounter, QueryPerformanceFrequency, RtlVirtualUnwind, GetEnvironmentVariableW, HeapReAlloc, HeapFree, WideCharToMultiByte, WaitForSingleObjectEx, GetCurrentProcessId, CreateMutexA, ReleaseMutex, SetFilePointerEx, SetFileInformationByHandle, SetFileTime, DuplicateHandle, OpenProcess, WaitForSingleObject, AddVectoredExceptionHandler, SetThreadStackGuarantee, GetCurrentThread, SetLastError, GetCurrentDirectoryW, GetEnvironmentStringsW, GetCommandLineW, AssignProcessToJobObject, EncodePointer, RtlUnwind, OpenMutexW, CopyFileExW, MoveFileExW, CreateDirectoryW, GetFinalPathNameByHandleW, DeviceIoControl, GetFileInformationByHandleEx, CreateMutexW, SwitchToThread, CreateEventW, DeleteFileW, FindFirstFileExW, FindClose, SetEnvironmentVariableW, InitializeSListHead, GetTempPathW, ExitProcess, SetUnhandledExceptionFilter, CancelIo, RtlUnwindEx, GetModuleHandleW, MultiByteToWideChar, WriteConsoleW, GetStdHandle, GetConsoleOutputCP, CreateWaitableTimerExW, SetWaitableTimer, CreateThread, WaitForMultipleObjects, ReadFileEx, SleepEx, FreeEnvironmentStringsW, CompareStringOrdinal, GetSystemDirectoryW, GetWindowsDirectoryW, CreateProcessW, WriteFileEx, GetSystemTimePreciseAsFileTime, GetSystemInfo, GetExitCodeProcess, RtlCaptureContext, RtlLookupFunctionEntry, FindNextFileW, GetModuleHandleA, Sleep, GetProcAddress, GetLastError, CloseHandle, InitializeCriticalSectionEx, LoadLibraryExW, GetCurrentProcess, DeleteCriticalSection

### user32.dll (121)
AdjustWindowRect, RedrawWindow, RegisterClassExW, ClientToScreen, GetClientRect, GetWindowLongW, ScreenToClient, CreateWindowExW, GetCursorPos, TranslateAcceleratorW, DefWindowProcW, DestroyWindow, MonitorFromWindow, DrawTextW, GetWindowDC, OffsetRect, GetMenuBarInfo, DestroyMenu, DrawIconEx, CheckMenuItem, GetMenuItemInfoW, RemoveMenu, CreatePopupMenu, CreateMenu, SetMenuItemInfoW, SendMessageW, InsertMenuW, TrackPopupMenu, PostQuitMessage, CreateAcceleratorTableW, PostThreadMessageW, VkKeyScanW, DrawMenuBar, SetMenu, CreateIcon, GetAsyncKeyState, GetKeyboardState, MapVirtualKeyExW, GetKeyboardLayout, ToUnicodeEx, GetKeyState, SystemParametersInfoA, SetPropW, SetWindowLongW, EnableMenuItem, GetSystemMenu, GetMenu, ShowCursor, ClipCursor, MonitorFromRect, IsWindowVisible, GetRawInputData, SetWindowTextW, GetClipCursor, GetWindowTextLengthW, SetWindowDisplayAffinity, SendInput, SetForegroundWindow, DestroyIcon, LoadImageW, EnumDisplayMonitors, MonitorFromPoint, PostMessageW, RegisterRawInputDevices, ReleaseCapture, SetCapture, MsgWaitForMultipleObjectsEx, PeekMessageW, DispatchMessageW, RegisterWindowMessageA, SetParent, MapWindowPoints, GetWindow, SetFocus, ShowWindow, ReleaseDC, IsProcessDPIAware, GetDC, EnableWindow, IsWindowEnabled, GetMessageW, GetWindowRect, SetWindowLongPtrW, GetParent, FindWindowExW, SetWindowRgn, GetSystemMetrics, IsIconic, EnumChildWindows, DispatchMessageA, GetWindowLongPtrW, TranslateMessage, DestroyAcceleratorTable, GetMessageA, GetForegroundWindow, SetWindowPos, AppendMenuW, RegisterTouchWindow, IsWindow, AdjustWindowRectEx, FlashWindowEx, GetActiveWindow, UpdateWindow, InvalidateRect, SetCursorPos, GetWindowTextW, LoadCursorW, InvalidateRgn, GetWindowPlacement, SetWindowPlacement, ChangeDisplaySettingsExW, GetUpdateRect, MapVirtualKeyW, ValidateRect, SetCursor, CloseTouchInputHandle, GetTouchInputInfo, TrackMouseEvent, SystemParametersInfoW, FillRect, GetMonitorInfoW

### api-ms-win-core-synch-l1-2-0.dll (3)
WakeByAddressSingle, WakeByAddressAll, WaitOnAddress

### comctl32.dll (4)
DefSubclassProc, RemoveWindowSubclass, SetWindowSubclass, TaskDialogIndirect

### ole32.dll (10)
CoCreateInstance, RegisterDragDrop, CoInitialize, CoTaskMemFree, CoUninitialize, OleInitialize, CoTaskMemAlloc, CoInitializeEx, CoCreateFreeThreadedMarshaler, RevokeDragDrop

### gdi32.dll (12)
SetBkMode, CreateDIBSection, CreateSolidBrush, CombineRgn, DeleteObject, CreateRectRgn, SetTextColor, DeleteDC, CreateCompatibleDC, SelectObject, BitBlt, GetDeviceCaps

### dwmapi.dll (3)
DwmSetWindowAttribute, DwmEnableBlurBehindWindow, DwmGetWindowAttribute

### shlwapi.dll (1)
SHCreateMemStream

### shell32.dll (9)
SHAppBarMessage, ShellExecuteW, DragFinish, ILCreateFromPathW, DragQueryFileW, ILFree, SHGetKnownFolderPath, ShellExecuteExW, SHOpenFolderAndSelectItems

### oleaut32.dll (4)
GetErrorInfo, SysFreeString, SetErrorInfo, SysStringLen

### ws2_32.dll (21)
closesocket, getsockname, getsockopt, getpeername, accept, recv, WSASend, send, setsockopt, ioctlsocket, WSAIoctl, WSASocketW, bind, listen, shutdown, freeaddrinfo, WSAGetLastError, getaddrinfo, WSACleanup, connect, WSAStartup

### bcrypt.dll (1)
BCryptGenRandom

### ADVAPI32.dll (5)
EventWriteTransfer, EventRegister, EventSetInformation, EventUnregister, SystemFunction036

### api-ms-win-crt-math-l1-1-0.dll (31)
round, asin, _dclass, floorf, log2, sqrtf, pow, roundf, ldexp, atan, floor, trunc, atan2, ceil, cos, cosh, exp, ceilf, frexp, fmod, log, log10, sin, sinh, sqrt, tan, tanh, modf, __setusermatherr, _dsign, acos

### api-ms-win-crt-string-l1-1-0.dll (26)
strncat, strcspn, iscntrl, isgraph, strcoll, isprint, isalnum, strspn, strncmp, ispunct, strncpy, isxdigit, isdigit, islower, isupper, isalpha, toupper, _wcsicmp, wcslen, wcscmp, strlen, isspace, strpbrk, strcmp, strcpy_s, tolower

### api-ms-win-crt-heap-l1-1-0.dll (8)
_aligned_free, _set_new_mode, malloc, free, _aligned_malloc, realloc, calloc, _callnewh

### api-ms-win-crt-stdio-l1-1-0.dll (27)
fopen, __stdio_common_vfscanf, _set_fmode, tmpfile, setvbuf, freopen, ferror, _popen, _pclose, fwrite, __stdio_common_vsprintf, feof, __p__commode, getc, ftell, fseek, __acrt_iob_func, ungetc, __stdio_common_vfprintf, fgets, fflush, clearerr, tmpnam, fputs, __stdio_common_vsprintf_s, fclose, fread

### api-ms-win-crt-runtime-l1-1-0.dll (24)
_get_initial_narrow_environment, _initterm, _initterm_e, _initialize_narrow_environment, _configure_narrow_argv, _set_app_type, system, _exit, __p___argc, _seh_filter_exe, _errno, strerror, __p___argv, abort, terminate, _crt_atexit, _register_onexit_function, _initialize_onexit_table, exit, _cexit, _wassert, _invoke_watson, _register_thread_local_exe_atexit_callback, _c_exit

### api-ms-win-crt-locale-l1-1-0.dll (3)
setlocale, localeconv, _configthreadlocale

### api-ms-win-crt-convert-l1-1-0.dll (8)
strtod, strtoll, wcstol, _ultow_s, _wtoi, strtoull, strtoul, atoi

### api-ms-win-crt-environment-l1-1-0.dll (1)
getenv

### api-ms-win-crt-time-l1-1-0.dll (9)
strftime, _time64, clock, _gmtime64, _difftime64, _localtime64, _mktime64, _gmtime64_s, _localtime64_s

### api-ms-win-crt-filesystem-l1-1-0.dll (2)
rename, remove

### api-ms-win-crt-utility-l1-1-0.dll (2)
rand, srand

### MSVCP140.dll (36)
?_Xout_of_range@std@@YAXPEBD@Z, ?_Xbad_function_call@std@@YAXXZ, ?__ExceptionPtrCreate@@YAXPEAX@Z, ?__ExceptionPtrDestroy@@YAXPEAX@Z, ?xsgetn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JPEAD_J@Z, ?__ExceptionPtrCopy@@YAXPEAXPEBX@Z, ?__ExceptionPtrToBool@@YA_NPEBX@Z, ?__ExceptionPtrRethrow@@YAXPEBX@Z, _Query_perf_frequency, _Mtx_lock, _Mtx_unlock, ?_Throw_Cpp_error@std@@YAXH@Z, ?uncaught_exception@std@@YA_NXZ, ??0?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAA@XZ, ?_Xlength_error@std@@YAXPEBD@Z, ?_Lock@?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAAXXZ, ?sputn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAA_JPEBD_J@Z, ?_Unlock@?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAAXXZ, ?showmanyc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JXZ, _Query_perf_counter, ??1?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAA@XZ, ?sputc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAAHD@Z, ?_Pninc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAAPEADXZ, ??1?$basic_ios@DU?$char_traits@D@std@@@std@@UEAA@XZ, ?setstate@?$basic_ios@DU?$char_traits@D@std@@@std@@QEAAXH_N@Z, ??0?$basic_ios@DU?$char_traits@D@std@@@std@@IEAA@XZ, ?_Osfx@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAXXZ, ??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@_K@Z, ?flush@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@XZ, ??0?$basic_iostream@DU?$char_traits@D@std@@@std@@QEAA@PEAV?$basic_streambuf@DU?$char_traits@D@std@@@1@@Z, ??1?$basic_iostream@DU?$char_traits@D@std@@@std@@UEAA@XZ, ?imbue@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAXAEBVlocale@2@@Z, ?sync@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAHXZ, ?setbuf@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAPEAV12@PEAD_J@Z, ?xsputn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JPEBD_J@Z, ?uflow@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAHXZ

## LOAD CONFIG / TLS / SECURITY
- TLS: 1 callback, array VA 0x140ea2a80, callback VA 0x140b7c820 in .text (REA load-config and pefile agree on array VA).
- Security cookie VA 0x141a323c0.
- SEHandlerCount 0 (PE32+, SafeSEH not applicable). No SEH handler table.
- GuardFlags 0x100 = IMAGE_GUARD_CF_INSTRUMENTED only. GuardCFFunctionCount 0, no CF function table. Flag claims are inferred, not checked against instructions.
- DllCharacteristics 0x8160.

## AUTHENTICODE
- IMAGE_DIRECTORY_ENTRY_SECURITY: VA 0, size 0. **Unsigned** in the embedded sense. Catalog signing not checked.

## RUST CRATE INVENTORY
Derived from registry paths `index.crates.io-1949cf8c6b5b557f\<crate>-<ver>\src\...`. 90 distinct crate+version pairs; occ = path-string occurrences.

| Crate | Version | Occ |
|---|---|---|
| anyhow | 1.0.102 | 2 |
| atomic-waker | 1.1.2 | 1 |
| axum | 0.8.9 | 20 |
| axum-core | 0.5.6 | 1 |
| base64 | 0.22.1 | 9 |
| brotli-decompressor | 5.0.1 | 9 |
| bytes | 1.11.1 | 21 |
| cfb | 0.7.3 | 5 |
| chrono | 0.4.45 | 10 |
| cookie | 0.18.1 | 1 |
| crossbeam-channel | 0.5.15 | 29 |
| data-encoding | 2.11.0 | 1 |
| dpi | 0.1.2 | 7 |
| flate2 | 1.1.9 | 3 |
| futures-channel | 0.3.32 | 10 |
| futures-core | 0.3.32 | 1 |
| futures-util | 0.3.32 | 10 |
| glob | 0.3.3 | 1 |
| hashbrown | 0.17.1 | 1 |
| http | 1.4.1 | 40 |
| http-body-util | 0.1.3 | 5 |
| httparse | 1.10.1 | 1 |
| httpdate | 1.0.3 | 1 |
| hyper | 1.10.1 | 29 |
| hyper-rustls | 0.27.9 | 1 |
| hyper-util | 0.1.20 | 68 |
| icu_collections | 2.2.0 | 2 |
| icu_normalizer | 2.2.0 | 1 |
| idna | 1.1.0 | 2 |
| indexmap | 2.14.0 | 12 |
| infer | 0.19.0 | 1 |
| ipnet | 2.12.0 | 1 |
| itoa | 1.0.18 | 6 |
| matchit | 0.8.4 | 7 |
| memchr | 2.8.1 | 6 |
| mime | 0.3.17 | 2 |
| miniz_oxide | 0.8.9 | 6 |
| mio | 1.2.1 | 6 |
| muda | 0.19.2 | 17 |
| once_cell | 1.21.4 | 8 |
| parking_lot_core | 0.9.12 | 3 |
| percent-encoding | 2.3.2 | 1 |
| phf | 0.13.1 | 1 |
| phf_shared | 0.13.1 | 1 |
| rand_chacha | 0.9.0 | 1 |
| regex | 1.12.3 | 1 |
| regex-automata | 0.4.14 | 2 |
| reqwest | 0.12.28 | 21 |
| ring | 0.17.14 | 42 |
| rmcp | 2.2.0 | 102 |
| rustls | 0.23.41 | 32 |
| rustls-pki-types | 1.15.0 | 4 |
| rustls-webpki | 0.103.13 | 8 |
| schemars | 1.2.1 | 4 |
| semver | 1.0.28 | 2 |
| serde | 1.0.228 | 1 |
| serde_core | 1.0.228 | 1 |
| serde_json | 1.0.150 | 13 |
| serialize-to-javascript | 0.1.2 | 1 |
| smallvec | 1.15.1 | 1 |
| socket2 | 0.6.4 | 1 |
| softbuffer | 0.4.8 | 2 |
| tao | 0.35.3 | 28 |
| tauri | 2.11.2 | 53 |
| tauri-plugin-opener | 2.5.4 | 4 |
| tauri-runtime-wry | 2.11.2 | 6 |
| tauri-utils | 2.9.2 | 3 |
| time | 0.3.47 | 1 |
| tokio | 1.52.3 | 137 |
| tokio-rustls | 0.26.4 | 3 |
| tokio-tungstenite | 0.29.0 | 15 |
| tokio-util | 0.7.18 | 1 |
| toml_edit | 0.22.24 | 18 |
| tower | 0.5.3 | 6 |
| tracing-core | 0.1.36 | 5 |
| tungstenite | 0.29.0 | 11 |
| unicode-segmentation | 1.13.3 | 2 |
| untrusted | 0.9.0 | 3 |
| url | 2.5.8 | 16 |
| urlpattern | 0.3.0 | 4 |
| uuid | 1.23.2 | 1 |
| want | 0.3.1 | 1 |
| webview2-com | 0.38.2 | 2 |
| windows | 0.61.3 | 4 |
| windows-core | 0.61.2 | 2 |
| windows-strings | 0.4.2 | 3 |
| winnow | 0.7.15 | 4 |
| winreg | 0.52.0 | 1 |
| wry | 0.55.1 | 4 |
| zip | 2.4.2 | 5 |

Toolchain: rustc `4a4ef493e3a1488c6e321570238084b38948f6db` (from `/rustc/<hash>/library` std paths), target `stable-x86_64-pc-windows-msvc`.

## POTASSIUM-AUTHORED MODULES (crate `potassium_tauri_lib`)
Module tokens from `potassium_tauri_lib::<mod>` paths. Purposes are inferred from neighbouring strings, not from code.

- `mcp` (19x)
- `ws` (3x)
- `luau` (1x)
- `moonscript` (1x)

Authored `src\*.rs` literals (crate-registry and std paths excluded):

- `src\backtrace.rs` (1x)
- `src\char\methods.rs` (1x)
- `src\chat.rs` (2x)
- `src\collections\btree\map\entry.rs` (1x)
- `src\collections\btree\navigate.rs` (1x)
- `src\collections\btree\node.rs` (1x)
- `src\dbghelp.rs` (1x)
- `src\decompiler.rs` (2x)
- `src\ffi\os_str.rs` (1x)
- `src\files.rs` (1x)
- `src\fmt.rs` (1x)
- `src\fmt\builders.rs` (1x)
- `src\fmt\mod.rs` (1x)
- `src\fmt\num.rs` (1x)
- `src\injector.rs` (1x)
- `src\integrations.rs` (1x)
- `src\io\mod.rs` (1x)
- `src\io\stdio.rs` (1x)
- `src\legacy.rs` (1x)
- `src\lib.rs` (5x)
- `src\mcp.rs` (3x)
- `src\net\display_buffer.rs` (1x)
- `src\net\ip_addr.rs` (1x)
- `src\net\parser.rs` (1x)
- `src\net\socket_addr.rs` (1x)
- `src\num\bignum.rs` (1x)
- `src\num\dec2flt\decimal_seq.rs` (1x)
- `src\num\dec2flt\parse.rs` (1x)
- `src\num\diy_float.rs` (1x)
- `src\num\flt2dec\mod.rs` (1x)
- `src\num\flt2dec\strategy\dragon.rs` (1x)
- `src\num\flt2dec\strategy\grisu.rs` (1x)
- `src\ops\function.rs` (1x)
- `src\panicking.rs` (2x)
- `src\path.rs` (1x)
- `src\raw\mod.rs` (1x)
- `src\raw_vec\mod.rs` (1x)
- `src\rt.rs` (1x)
- `src\seh.rs` (1x)
- `src\singleton.rs` (1x)
- `src\slice\memchr.rs` (1x)
- `src\slice\sort\shared\smallsort.rs` (1x)
- `src\str.rs` (1x)
- `src\str\pattern.rs` (3x)
- `src\symbolize\mod.rs` (1x)
- `src\sync.rs` (1x)
- `src\sync\lazy_lock.rs` (1x)
- `src\sync\once.rs` (1x)
- `src\sync\reentrant_lock.rs` (1x)
- `src\sys\args\windows.rs` (1x)
- `src\sys\env\windows.rs` (1x)
- `src\sys\fs\windows.rs` (1x)
- `src\sys\helpers\mod.rs` (1x)
- `src\sys\io\error\windows.rs` (1x)
- `src\sys\io\io_slice\windows.rs` (1x)
- `src\sys\net\connection\socket\mod.rs` (1x)
- `src\sys\pal\windows\mod.rs` (1x)
- `src\sys\pal\windows\os.rs` (1x)
- `src\sys\pal\windows\time.rs` (1x)
- `src\sys\pal\windows\winsock.rs` (1x)
- `src\sys\path\windows_prefix.rs` (1x)
- `src\sys\process\mod.rs` (1x)
- `src\sys\process\windows.rs` (1x)
- `src\sys\process\windows\child_pipe.rs` (1x)
- `src\sys\stdio\windows.rs` (1x)
- `src\sys\sync\rwlock\futex.rs` (1x)
- `src\sys\thread\windows.rs` (1x)
- `src\sys\thread_local\destructors\list.rs` (1x)
- `src\thread\current.rs` (1x)
- `src\thread\functions.rs` (1x)
- `src\thread\id.rs` (1x)
- `src\thread\local.rs` (1x)
- `src\thread\scoped.rs` (1x)
- `src\thread\thread.rs` (1x)
- `src\time.rs` (3x)
- `src\unicode\printable.rs` (1x)
- `src\v0.rs` (1x)
- `src\vec\mod.rs` (2x)
- `src\ws.rs` (4x)
- `src\wtf8.rs` (2x)
- `src\wtf8\mod.rs` (2x)

Adjacent-string evidence: `src\injector.rs` next to `No Roblox client found. Start the game, then attach.` (0x15796e0). `src\mcp.rs` next to `A valid Potassium MCP bearer token is required.` (0x148a5b0). `src\singleton.rs` next to `ROBLOX_singleton` (0x1486c17).

## PANIC SITES
Literal `panicked at ` occurrences: **2**, both generic (0x172e189, 0x172e2a7). No authored `.rs:NN` panic site was found; line numbers are not embedded in authored code strings.

Selected panic and assertion messages with crate source path:

- `A 0x1489be8 [internal exception] blocking task ran twice.[crates]\index.crates.io-1949cf8c6b5b557f\tokio-1.52.3\src\runtime\blocking\task.rs`
- `A 0x1489ec5 Server handshake failed.tungstenite::handshake::serverServer handshake done.`
- `A 0x148a2e8 Luau analyzer failed to initialize`
- `A 0x148a5b0 BearerA valid Potassium MCP bearer token is required.src\mcp.rs`
- `A 0x148c588 poisoned menu mutex[crates]\index.crates.io-1949cf8c6b5b557f\tauri-2.11.2\src\manager\menu.rs`
- `A 0x148d608 poisoned window manager[crates]\index.crates.io-1949cf8c6b5b557f\tauri-2.11.2\src\manager\window.rs`
- `A 0x148ff50 SizePositionPixelUnitassertion failed: validate_scale_factor(scale_factor)[crates]\index.crates.io-1949cf8c6b5b557f\dpi-0.1.2\src\lib.rs`
- `A 0x1491f70 windowtauri://resizetauri://movetauri://close-requestedtauri://destroyedtauri://blurtauri://focustauri://scale-changetauri://drag-entertauri://drag-overtauri://drag-droptauri://drag-leavetauri://theme-changedpathsposit`
- `A 0x14983c8 Setting context in handshaketokio_tungstenite::handshake`
- `A 0x14985a9 Doing handshake round.tungstenite::handshake::machineassertion failed: buf.has_remaining()`
- `A 0x1574ae8 Potassium's window did not answer. Open the workspace and try again.`
- `A 0x15796e0 No Roblox client found. Start the game, then attach.src\injector.rs`
- `A 0x1579740 Injector not found. Turn off your antivirus and restart Potassium.`
- `A 0x15a8449 poisoned menu mutex[crates]\index.crates.io-1949cf8c6b5b557f\tauri-2.11.2\src\manager\menu.rs`
- `A 0x15ab00e assertion failed: validate_scale_factor(scale_factor)`
- `A 0x15ab090 assertion failed: subclass_result.as_bool()[crates]\index.crates.io-1949cf8c6b5b557f\tao-0.35.3\src\platform_impl\windows\event_loop.rs`
- `A 0x15abe60 assertion failed: RegisterDragDrop(win.window.0, &file_drop_handler).is_ok()`
- `A 0x15f6520 the window did not answer`
- `A 0x16addd8 [internal exception] blocking task ran twice.[crates]\index.crates.io-1949cf8c6b5b557f\tokio-1.52.3\src\runtime\blocking\task.rs`
- `A 0x16bd2d0 assertion failed: RegisterDragDrop(win.window.0, &file_drop_handler).is_ok()`
- `A 0x16bdee0 assertion failed: subclass_result.as_bool()[crates]\index.crates.io-1949cf8c6b5b557f\tao-0.35.3\src\platform_impl\windows\event_loop.rs`
- `A 0x16be97c assertion failed: validate_scale_factor(scale_factor)[crates]\index.crates.io-1949cf8c6b5b557f\dpi-0.1.2\src\lib.rs`
- `A 0x16c0230 assertion failed: validate_scale_factor(scale_factor)[crates]\index.crates.io-1949cf8c6b5b557f\dpi-0.1.2\src\lib.rs`
- `A 0x16c52fe i@assertion failed: validate_scale_factor(scale_factor)[crates]\index.crates.io-1949cf8c6b5b557f\dpi-0.1.2\src\lib.rs`
- `A 0x16c6b0d assertion failed: validate_scale_factor(scale_factor)[crates]\index.crates.io-1949cf8c6b5b557f\dpi-0.1.2\src\lib.rs`
- `A 0x16ccac4 assertion failed: validate_scale_factor(scale_factor)[crates]\index.crates.io-1949cf8c6b5b557f\dpi-0.1.2\src\lib.rs`
- `A 0x16d4b48 [internal exception] blocking task ran twice.[crates]\index.crates.io-1949cf8c6b5b557f\tokio-1.52.3\src\runtime\blocking\task.rs`
- `A 0x1a2986e RegisterDragDrop`

## RUST RUNTIME LITERALS
Lines matching index/underflow/unwrap/RUST_BACKTRACE/thread literals: 6, mostly std-internal `assertion failed` from btree, borrowed_buf and io.

## ANTI-DEBUG / ANTI-VM
No hits for `check_debugger`, `IsDebuggerPresent`, `CheckRemoteDebugger`, `NtQueryInformationProcess`, `anti-sandbox`.
- `OutputDebugStringA` and `OutputDebugStringW` appear as strings. Not an anti-debug check on their own.
- VM-vendor strings (vmware, VirtualBox, qemu, sandboxie): none found in the byte scan.
- Verdict: no anti-debug or anti-VM markers. This is not proof of absence; no code-level check was disassembled.

## RESIDUAL GAPS
- REA unusable; no xrefs or decompile. Panic line numbers not recovered.
- Authenticode and catalog not checked. CFG state inferred from flags, not from .text.
- Module purposes are inferred from string neighbours.
