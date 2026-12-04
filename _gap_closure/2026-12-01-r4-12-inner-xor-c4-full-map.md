# R4-12: inner XOR-C4 full map of Potassium.dll

Target: `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll`
SHA256 `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233`, 10,548,736 bytes.
Machine 0x8664, ImageBase 0x180000000, SizeOfImage 0x523000, AddressOfEntryPoint RVA 0x3d7190, 6 sections.

Method: python -I 3.12.10 + pefile 2024.8.26. No REA. Scripts in scratchpad: `r4_explore.py`, `r4_main.py`, `r4_col.py`, `r4_ws2.py`.
Full data (every valid pointer, every vtable run, every COL/TD record, every NUL string, every thunk): `2026-12-01-r4-12-inner-xor-c4-full-map-data.txt` in this folder.

XOR-C4 here = single-byte XOR with 0xC4 over the section's raw bytes (mapped length = min(VirtualSize, SizeOfRawData)).

## Verdicts on the round inputs

| Claim | Result | Evidence |
|---|---|---|
| Gap 9b: 9,250 valid pointers after decode | **Reproduced exactly** | 9,250 qwords decode to VA in `.text` (0x180001000..0x1803EAC41) |
| Round-1: 817 encoded import descriptors | **Not reproduced** | DataDirectory[1] size 0x21C = 540 B = 26 descriptors + null terminator. 5-dword descriptor-shaped scan over decoded `.rdata` finds the same 26 (all with `*.dll` names). |
| Round-1: 0 readable imports | **Explained by encoding** | Import directory (RVA 0x4D982C) and IAT (RVA 0x3EB000) are inside `.rdata`. After decode: 26 DLLs, 484 thunks, all names readable. |
| Round-2 / Gap 11b: TD + COL + vftable all XOR-covered | **Partly wrong** | COL and vftable live in `.rdata` (decoded). The 463 TD records and their names live in `.data`, which is **not** encoded (463 raw `.?A[A-Z]` hits, 0 after decode). |
| Round-4: COL count should match 463 TDs | **Does not match** | 278 COLs with strict filter (sig=1, offset=0, cdOffset=0, pSelf==own RVA). 364 with any offset/cdOffset. 463 TDs. |
| Potassium copy spec: "1 export" | **Not supported** | DataDirectory[0] = RVA 0 / size 0. pefile: no DIRECTORY_ENTRY_EXPORT. |
| "Entire .rdata is XOR-C4 covered" | **Supported for every structure checked** | Import dir, IAT, DLL names, API names, format strings, COLs, vtables all decode to valid structures. Not proven byte-for-byte for the ~100k non-pointer qwords (floats/tables/padding). |

## Section scope (byte-cited)

| Section | VA | VSize | Encoded? | Evidence |
|---|---|---|---|---|
| .text | 0x1000 | 0x3E9C41 | code, not decoded | not applicable |
| .rdata | 0x3EB000 | 0xF2748 | **XOR-C4 yes** | printable frac raw 0.132 -> decoded 0.410; `ntdll.dll` 0 raw / 2 decoded; `KERNEL32.dll` 0 / 1; `%s` 1 / 730 |
| .data | 0x4DE000 | 0x1B0E8 | **no** | printable frac raw 0.640; `.?A[A-Z]` 463 raw / 0 decoded |
| .pdata | 0x4FA000 | 0x20A84 | **no** | 2000/2000 RUNTIME_FUNCTION rows have begin/end inside .text raw; decoded 0/2000 |
| .rsrc | 0x51B000 | 0xF8 | not tested beyond printable fraction | |
| .reloc | 0x51C000 | 0x6338 | **no** | 83/83 base-reloc blocks valid raw (page % 0x1000 == 0, page < SizeOfImage); decoded 0/1 |

DataDirectory: [1] Import 0x4D982C/0x21C (in .rdata); [6] Debug 0x48EAC0/0x38; [9] TLS 0x48EB00/0x28; [10] LoadConfig 0x48E980/0x140; [12] IAT 0x3EB000/0xFF0 (510 slots); [13] DelayImport 0; [11] BoundImport 0; [0] Export 0; [5] BaseReloc 0x51C000/0x6338.

## .rdata decoded pointer histogram

NQ = 124,137 aligned qwords (decoded `.rdata`, 8-aligned from section start 0x3EB000).

| Category | Count |
|---|---|
| other (non-pointer data: floats, strings, tables, misc) | 100,334 |
| zero | 6,352 |
| small constant (< 0x10000) | 3,468 |
| VA -> .text | **9,250** |
| VA -> .rdata | 2,135 |
| RVA-like (0x10000..SizeOfImage) -> .rdata | 1,752 |
| RVA-like -> .text | 755 |
| RVA-like -> .data | 83 |
| RVA-like -> .pdata | 6 |
| VA -> .data | 2 |

Sum check: 124,137. "RVA-like" = value in [0x10000, 0x523000) that is not an ImageBase-relative VA. These are either RVA-encoded pointers (e.g. IMAGE_IMPORT_BY_NAME pointers in the IAT) or coincidental integers; not separated further.

Text-pointer runs (>=2 consecutive VA->.text qwords): **432 runs, 9,171 slots**.
For 325 of the 432 runs the qword directly before the first slot is a VA to a COL record (sig=1, pSelf == own RVA). 0 resolved as a low-dword RVA. Remaining 107 runs have no COL prefix.

### Top 50 text-pointer runs by slot count

| VA | Slots | First-slot RVA |
|---|---|---|
| 0x1803EC030 | 3705 | 0x092480 |
| 0x1804829B0 | 70 | 0x182910 |
| 0x180481AA0 | 66 | 0x168830 |
| 0x180481CB8 | 66 | 0x162F50 |
| 0x180481F20 | 66 | 0x1828C0 |
| 0x180482138 | 66 | 0x182770 |
| 0x180482350 | 66 | 0x182940 |
| 0x180482580 | 66 | 0x182770 |
| 0x180482798 | 66 | 0x1827E0 |
| 0x180482BE8 | 66 | 0x182870 |
| 0x180482E00 | 66 | 0x182770 |
| 0x180483018 | 66 | 0x18B210 |
| 0x180483230 | 66 | 0x189910 |
| 0x180483448 | 66 | 0x18D090 |
| 0x180483660 | 66 | 0x18D9F0 |
| 0x180483888 | 66 | 0x190190 |
| 0x180483AA0 | 66 | 0x190ED0 |
| 0x1803F7A58 | 61 | 0x1F8F30 |
| 0x1803F7C68 | 61 | 0x23DDE0 |
| 0x1803F7EA0 | 61 | 0x2EBCA0 |
| 0x1803F80E8 | 61 | 0x2EBC30 |
| 0x1803F8308 | 61 | 0x2EBBC0 |
| 0x1803F86A8 | 61 | 0x1F8FB0 |
| 0x1804846C8 | 61 | 0x1F8FB0 |
| 0x180484958 | 61 | 0x1F8FB0 |
| 0x180484E68 | 61 | 0x1F8FB0 |
| 0x1804874D0 | 61 | 0x1F8FB0 |
| 0x1803F61D0 | 52 | 0x1F9420 |
| 0x1803F6398 | 52 | 0x1F9420 |
| 0x1803F49A8 | 49 | 0x2CF110 |
| 0x1803F6DB0 | 49 | 0x1F9CB0 |
| 0x1803F6F60 | 49 | 0x1F9CB0 |
| 0x1804843E8 | 49 | 0x1F9AB0 |
| 0x180485778 | 49 | 0x1F9CB0 |
| 0x1803F3E00 | 48 | 0x2CE2A0 |
| 0x180484CA0 | 48 | 0x1F9D30 |
| 0x1803F36C8 | 46 | 0x2CCC90 |
| 0x1803F39F0 | 46 | 0x2CCC90 |
| 0x1803F6038 | 46 | 0x1F9110 |
| 0x1803F3528 | 45 | 0x25E560 |
| 0x1803F3860 | 45 | 0x2CCCD0 |
| 0x1803F3B88 | 45 | 0x2CCCD0 |
| 0x1803F3FB8 | 45 | 0x2CE260 |
| 0x1803F4148 | 45 | 0x2CE260 |
| 0x1803F44B0 | 45 | 0x2CF0E0 |
| 0x1803F5EA8 | 45 | 0x21F600 |
| 0x1803F8518 | 45 | 0x2EBCE0 |
| 0x1803F9570 | 45 | 0x2F6BF0 |
| 0x1803F9860 | 45 | 0x2FA650 |
| 0x180483F80 | 33 | 0x209E40 |

Caveats:
- The 3705-slot run at RVA 0x3EC030 starts immediately after the IAT (IAT ends 0x3EBFF0). Its prefix qword at 0x3EC028 decodes to 0x0, so it has no COL and is **not** a class vtable by the COL test. Its role is not established here.
- The COL-prefix status of each of the other 49 listed runs was not tabulated individually; the companion file lists all 432 runs but without per-run COL flags.
- "Vtable" for a run is a candidate: the test is "consecutive VA->.text qwords", not a proof of class membership.

## COL / TD (RTTI)

- COL records, strict (sig=1, offset=0, cdOffset=0, pSelf == own RVA): **278**. 273/278 have pTypeDescriptor pointing at a TD record start in `.data`.
- COL records, relaxed (sig=1, pSelf == own RVA, any offset/cdOffset): **364**. Offset values: 0 (278), 8 (60), 56 (9), 16 (4), 96 (3), others. cdOffset: 0 (360), 4 (4). Non-zero offsets are consistent with multiple/virtual inheritance.
- TD records in `.data` (`.?A[VUWTNE]...@`+NUL): **463**. Matches the round-2 count, but these are plain bytes, not encoded.
- COL 364 vs TD 463: no match. Not resolved here. The gap is not explained by this data alone.

## Format strings

NUL-terminated printable runs (>=4 bytes) in decoded `.rdata`: **6,132**. Containing `%`: **944**.
Content is libcurl diagnostic text (e.g. `multi_perform(running=%u)`, `Connection #%lld to host %s left intact`, `Hostname '%s' was found in DNS cache`, `cr_mime_read(len=%zu)`). The strings match libcurl diagnostic text (identification from string content only, not from a code compare).

Specifier counts (top 30): `%s` 618, `%d` 288, `%zu` 136, `%u` 129, `%lld` 82, `%.*s` 36, `%c` 30, `%02x` 29, `%x` 25, `%04x` 22, `%02d` 20, `%02X` 19, `%.3f` 19, `%X` 16, `%03d` 13, `%.2s` 10, `%lu` 9, `%zd` 9, `%%` 9, `%0.3f` 8, `%.17g` 8, `%3d` 7, `%.9g` 7, `%hu` 6, `%ld` 6, `%lx` 6, `%i` 5, `%4lld` 5, `%08X` 4, `%3lld` 4.

### Top 100 (address order, first 100 of 944)

```
0x3fd0a0 Unknown error %d (%#x)
0x3fd0b8 Unknown error %lu (0x%08lX)
0x3fd9d0 SEC_E_ILLEGAL_MESSAGE (0x%08X) - This error usually occurs when a fatal SSL/TLS alert is received (e.g. handshake failed). More detail may be available in the Windows System event log.
0x3fda90 %s (0x%08X) - %s
0x3fdaa8 %s (0x%08X)
0x3fdb80 -> [%s]
0x3fdb88 added, transfers=%u
0x3fdba0 Connection still in use %zu, no more multi_done now!
0x3fdbe0 multi_done, not reusing connection=%lld, forbid=%d, close=%d, premature=%d, conn_multiplex=%d
0x3fdc40 Connection #%lld to host %s left intact
0x3fdc68 multi_done: status: %d prem: %d done: %d
0x3fdc98 removed, transfers=%u
0x3fdcb0 multi_getsock: unexpected multi state %d
0x3fdce0 %s pollset[], timeouts=%zu, paused %d/%d (r/w)
0x3fdd18 %s pollset[fd=%qd %s%s], timeouts=%zu
0x3fdd40 %s pollset[fd=%qd %s%s, fd=%qd %s%s], timeouts=%zu
0x3fdd78 %s pollset[fds=%u], timeouts=%zu
0x3fddf0 Resolving timed out after %lld milliseconds
0x3fde20 Connection timed out after %lld milliseconds
0x3fde50 Operation timed out after %lld milliseconds with %lld out of %lld bytes received
0x3fdeb0 Operation timed out after %lld milliseconds with %lld bytes received
0x3fdf28 Hostname '%s' was found in DNS cache
0x3fdf78 multi_perform(running=%u)
0x3fdfb0 Curl_multi_will_close fd=%qd
0x3fdfd0 Internal error removing splay node = %d
0x3fdff8 Internal error clearing splay node = %d
0x3fe0a8 could not allocate xfer_buf of %zu bytes
0x3fe138 could not allocate xfer_ulbuf of %zu bytes
0x3fe168 ignoring failed cookie_init for %s
0x3fe1c8 oversized cookie dropped, name/val %zu + %zu bytes
0x3fe270 skipped cookie with bad tailmatch domain: %s
0x3fe2e0 cookie '%s' for domain '%s' dropped, would overlay an existing cookie
0x3fe340 %s cookie %s="%s" for domain %s, path %s, expire %lld
0x3fe378 WARNING: failed to open cookie file "%s"
0x3fe3a8 Included max number of cookies (%zu) in request!
0x3fe488 WARNING: failed to save cookies in %s: %s
0x3fe4e0 abort upload after having sent %lld bytes
0x3fe520 upload completely sent off: %lld bytes
0x3fe590 Shutdown send direction error: %d. Broken server? Proceeding as if everything is ok.
0x3fe678 %s%s.netrc
0x3fe688 %s%s_netrc
0x3fea04 "%22
0x3fea88 Content-Type: %s%s%s
0x3feb08 Content-Disposition: %s%s%s%s%s%s%s
0x3feb50 Content-Transfer-Encoding: %s
0x3feb98 cr_mime_read(len=%zu) is errored -> %d, eos=0
0x3febc8 cr_mime_read(len=%zu) seen eos -> 0, eos=1
0x3febf8 cr_mime_read(len=%zu), small read, using tmp
0x3fec28 cr_mime_read(len=%zu), mime_read() -> %zd
0x3fec58 client mime read EOF fail, only %lld/%lld of needed bytes read
0x3fecb8 cr_mime_read(len=%zu), paused by callback
0x3fed30 cr_mime_read(len=%zu, total=%lld, read=%lld) -> %d, %zu, %d
0x3fed70 Could only read %lld bytes from the mime post
0x3fee10 %s[CPOOL] destroy, %zu connections
0x3fee40 Discarding connection #%lld from %zu to reach destination limit of %zu
0x3fee90 Discarding connection #%lld from %zu to reach total limit of %zu
0x3feee0 [CPOOL] added connection %lld. The cache now contains %zu members
0x3fef28 Connection pool is full, closing the oldest of %zu/%u
0x3fef60 [CPOOL] not discarding #%lld still in use by %zu transfers
0x3fefb8 %s connection #%lld
0x3fefd0 closing connection #%lld
0x3feff0 ev %s, call(fd=%qd, ev=REMOVE)
0x3ff010 ev update fd=%qd, action '%s%s' -> '%s%s' (%d/%d r/w)
0x3ff048 ev update call(fd=%qd, ev=%s%s)
0x3ff068 ev new entry fd=%qd
0x3ff090 ev entry fd=%qd, added %s #%lld, total=%zu/%zu (xfer/conn)
0x3ff0d0 ev entry fd=%qd, conn lost interest but is not registered
0x3ff110 ev entry fd=%qd, transfer lost interest but is not registered
0x3ff150 ev entry fd=%qd, removed transfer, total=%zu/%zu (xfer/conn)
0x3ff348 adjust_pollset, POLLOUT fd=%qd
0x3ff368 adjust_pollset, POLLIN fd=%qd
0x3ff3d8  public key hash: sha256//%s
0x3ff408 %s%s%s%s
0x3ff440 cf_connect() -> %d, done=%d
0x3ff460 ssl_cf_set_earlydata(len=%zu) -> %zd
0x3ff488 Server accepted %zu bytes of TLS early data.
0x3ff4d8 cf_recv(len=%zu) -> %zd, %d
0x3ff4f8 cf_shutdown -> %d, done=%d
0x3ff530 select/poll on SSL socket, errno: %d
0x3ff578 shutdown and remove SSL, done -> %d
0x3ff5a0 ALPN: asked for '%s' from previous session, but server did not confirm it. Refusing to continue.
0x3ff610 ALPN: asked for '%s' from previous session, but server selected '%.*s'. Refusing to continue.
0x3ff670 ALPN: server confirmed to use '%s'
0x3ff6e8 unsupported ALPN protocol: '%.*s'
0x3ff710 ALPN: deferred handshake for early data using '%.*s'.
0x3ff748 ALPN: server accepted %.*s
0x3ff800 shutdown start on%s connection
0x3ff838 shut down failed with %d
0x3ff8d0 Curl_conn_connect(block=%d) -> %d, done=%d
0x3ff900 Curl_conn_connect(), filter returned %d
0x3ff960 Curl_conn_connect(block=1), Curl_poll() -> %d
0x3ffba8 Too old connection (%lld seconds idle), disconnect it
0x3ffbe0 Too old connection (%lld seconds since creation), disconnect it
0x3ffc20 Connection %lld seems to be dead
0x3ffc48 Connection #%lld is not open enough, cannot reuse
0x3ffcd8 client side MAX_CONCURRENT_STREAMS reached, skip (%zu)
0x3ffd10 MAX_CONCURRENT_STREAMS reached, skip (%zu)
0x3ffda0 Connected 2nd connection to %s port %u
0x3ffdc8 Connected to %s (%s) port %u
0x3ffe38 Protocol "%s" %s%s
```

Note: the "top 100" is the first 100 by .rdata address. Ranking by a different key is a one-line change in the script; the full 944 are in the companion file.

## Import directory (26 descriptors, not 817)

Import directory RVA 0x4D982C, size 0x21C, inside `.rdata`. Walk stops at the all-zero descriptor (26th entry).

| # | DLL | OFT RVA | FT RVA | Thunks |
|---|---|---|---|---|
| 1 | WS2_32.dll | 0x4DA400 | 0x3EB9B8 | 35 |
| 2 | CRYPT32.dll | 0x4D9AC0 | 0x3EB078 | 16 |
| 3 | KERNEL32.dll | 0x4D9B90 | 0x3EB148 | 80 |
| 4 | USER32.dll | 0x4DA168 | 0x3EB720 | 57 |
| 5 | GDI32.dll | 0x4D9B58 | 0x3EB110 | 1 |
| 6 | ADVAPI32.dll | 0x4D9A48 | 0x3EB000 | 14 |
| 7 | SHELL32.dll | 0x4DA158 | 0x3EB710 | 1 |
| 8 | MSVCP140.dll | 0x4D9E18 | 0x3EB3D0 | 103 |
| 9 | IMM32.dll | 0x4D9B68 | 0x3EB120 | 4 |
| 10 | D3DCOMPILER_47.dll | 0x4D9B48 | 0x3EB100 | 1 |
| 11 | bcrypt.dll | 0x4DAA18 | 0x3EBFD0 | 1 |
| 12 | ntdll.dll | 0x4DAA28 | 0x3EBFE0 | 1 |
| 13 | VCRUNTIME140_1.dll | 0x4DA3F0 | 0x3EB9A8 | 1 |
| 14 | VCRUNTIME140.dll | 0x4DA338 | 0x3EB8F0 | 22 |
| 15 | api-ms-win-crt-stdio-l1-1-0.dll | 0x4DA808 | 0x3EBDC0 | 33 |
| 16 | api-ms-win-crt-heap-l1-1-0.dll | 0x4DA5D8 | 0x3EBB90 | 7 |
| 17 | api-ms-win-crt-utility-l1-1-0.dll | 0x4DAA00 | 0x3EBFB8 | 2 |
| 18 | api-ms-win-crt-string-l1-1-0.dll | 0x4DA918 | 0x3EBED0 | 23 |
| 19 | api-ms-win-crt-convert-l1-1-0.dll | 0x4DA530 | 0x3EBAE8 | 10 |
| 20 | api-ms-win-crt-runtime-l1-1-0.dll | 0x4DA760 | 0x3EBD18 | 20 |
| 21 | api-ms-win-crt-filesystem-l1-1-0.dll | 0x4DA598 | 0x3EBB50 | 7 |
| 22 | api-ms-win-crt-math-l1-1-0.dll | 0x4DA648 | 0x3EBC00 | 34 |
| 23 | api-ms-win-crt-time-l1-1-0.dll | 0x4DA9D8 | 0x3EBF90 | 4 |
| 24 | api-ms-win-crt-environment-l1-1-0.dll | 0x4DA588 | 0x3EBB40 | 1 |
| 25 | api-ms-win-crt-locale-l1-1-0.dll | 0x4DA618 | 0x3EBBD0 | 5 |
| 26 | api-ms-win-crt-conio-l1-1-0.dll | 0x4DA520 | 0x3EBAD8 | 1 |

Totals: **484 thunks** (named 459 + ordinal 25), 26 DLLs. IAT: 510 slots = 484 + 26 null terminators. IAT slot values (decoded): 459 IMAGE_IMPORT_BY_NAME RVAs, 25 ordinal thunks, 26 zero.
Note: "low hundreds" from the brief is consistent with 484 only loosely; the count is 484.

## Per-DLL API list (decoded)

Names as decoded from IMAGE_IMPORT_BY_NAME. MSVCP140 names are left mangled (not demangled here).

**WS2_32.dll (35: 25 ordinal, 10 named)** named: WSAEventSelect, inet_pton, WSACreateEvent, WSACloseEvent, freeaddrinfo, WSAWaitForMultipleEvents, WSAEnumNetworkEvents, getaddrinfo, WSAIoctl, WSAResetEvent.
Ordinals resolved against this host's `C:\Windows\System32\ws2_32.dll` export table (196 exports, Windows 10.0.26300). Ordinal to name is host-build dependent; the mapping below is the host's, not a byte claim about Potassium's runtime host.
ord 1 accept, 2 bind, 3 closesocket, 4 connect, 5 getpeername, 6 getsockname, 7 getsockopt, 8 htonl, 9 htons, 10 ioctlsocket, 13 listen, 15 ntohs, 16 recv, 17 recvfrom, 18 select, 19 send, 20 sendto, 21 setsockopt, 23 socket, 57 gethostname, 111 WSAGetLastError, 112 WSASetLastError, 115 WSAStartup, 116 WSACleanup, 151 __WSAFDIsSet.
Ordinals present: 1,2,3,4,5,6,7,8,9,10,13,15,16,17,18,19,20,21,23,57,111,112,115,116,151 = 25.

**CRYPT32.dll (16):** CertFreeCertificateChainEngine, CertCreateCertificateChainEngine, CertFindCertificateInStore, CertGetCertificateChain, CertOpenStore, CertCloseStore, CertEnumCertificatesInStore, CertGetNameStringW, CryptQueryObject, CertFindExtension, CertAddCertificateContextToStore, CryptDecodeObjectEx, PFXImportCertStore, CryptStringToBinaryW, CertFreeCertificateChain, CertFreeCertificateContext.

**KERNEL32.dll (80):** LoadLibraryA, QueryPerformanceFrequency, GetProcAddress, VerSetConditionMask, GetModuleHandleW, FreeLibrary, QueryPerformanceCounter, FormatMessageA, CreateEventW, SetEvent, CloseHandle, ResetEvent, RaiseException, GetLastError, AddVectoredExceptionHandler, GetVolumeInformationW, DeviceIoControl, Sleep, CreateFileA, CreateThread, GetComputerNameA, GetCurrentProcess, K32GetModuleInformation, SetLastError, ReleaseSRWLockExclusive, AcquireSRWLockExclusive, FormatMessageW, EnterCriticalSection, LeaveCriticalSection, InitializeCriticalSectionEx, DeleteCriticalSection, GetSystemDirectoryW, LoadLibraryW, SleepEx, GetTickCount, GetFullPathNameW, MoveFileExW, WaitForSingleObjectEx, GetEnvironmentVariableA, GetStdHandle, GetFileType, ReadFile, PeekNamedPipe, WaitForMultipleObjects, GetCurrentProcessId, VerifyVersionInfoW, CreateFileW, GetFileSizeEx, GetSystemTimeAsFileTime, MoveFileExA, FindClose, FindFirstFileW, FindNextFileW, SleepConditionVariableSRW, GetCurrentThreadId, LocalFree, GetLocaleInfoEx, GetCurrentDirectoryW, CreateDirectoryW, FindFirstFileExW, GetFileAttributesExW, GetFileInformationByHandle, GetFinalPathNameByHandleW, SetFileInformationByHandle, CreateFile2, AreFileApisANSI, CopyFile2, GetFileInformationByHandleEx, InitOnceComplete, InitOnceBeginInitialize, WakeAllConditionVariable, GlobalUnlock, WideCharToMultiByte, GlobalLock, GlobalFree, GlobalAlloc, MultiByteToWideChar, GetModuleHandleA, InitializeSListHead, GetLocaleInfoA.

**USER32.dll (57):** GetClipboardData, SetClipboardData, EmptyClipboard, CloseClipboard, OpenClipboard, GetCursorPos, ReleaseDC, SetCursorPos, IsIconic, SetForegroundWindow, ReleaseCapture, IsWindowUnicode, GetClientRect, SetWindowLongW, SetCursor, SetCapture, LoadCursorW, BringWindowToTop, SetFocus, SetLayeredWindowAttributes, GetPropA, GetForegroundWindow, GetKeyboardLayout, TrackMouseEvent, IsChild, ClientToScreen, GetMonitorInfoW, GetCapture, ShowWindow, WindowFromPoint, RegisterClassExW, SetWindowTextW, ScreenToClient, CreateWindowExW, EnumDisplayMonitors, SetWindowLongPtrW, MonitorFromWindow, SetWindowPos, GetDC, DestroyWindow, SetPropA, GetMessageExtraInfo, GetKeyState, CallWindowProcW, GetRegisteredRawInputDevices, RegisterRawInputDevices, MessageBoxA, RegisterClipboardFormatA, keybd_event, GetSystemMetrics, mouse_event, GetKeyNameTextA, GetAsyncKeyState, MapVirtualKeyA, GetWindowLongW, DefWindowProcW, AdjustWindowRectEx.

**GDI32.dll (1):** GetDeviceCaps.

**ADVAPI32.dll (14):** RegCreateKeyExW, RegOpenKeyExA, RegQueryValueExA, CryptReleaseContext, RegGetValueW, RegCloseKey, CryptImportKey, CryptDestroyKey, CryptDestroyHash, CryptHashData, CryptAcquireContextW, CryptGetHashParam, CryptCreateHash, CryptEncrypt.

**SHELL32.dll (1):** ShellExecuteA.

**MSVCP140.dll (103, mangled):** __crtLCMapStringA, ?set_new_handler@std@@YAP6AXXZP6AXXZ@Z, ?_Xout_of_range@std@@YAXPEBD@Z, ?_Xlength_error@std@@YAXPEBD@Z, ?_Xbad_alloc@std@@YAXXZ, ?_Getcvt@_Locinfo@std@@QEBA?AU_Cvtvec@@XZ, _Strxfrm, ??1_Lockit@std@@QEAA@XZ, ??0_Lockit@std@@QEAA@H@Z, ?_Getgloballocale@locale@std@@CAPEAV_Locimp@12@XZ, ?_Init@locale@std@@CAPEAV_Locimp@12@_N@Z, ?_Id_cnt@id@locale@std@@0HA, ?_Xregex_error@std@@YAXW4error_type@regex_constants@1@@Z, ?id@?$ctype@D@std@@2V0locale@2@A, ?id@?$collate@D@std@@2V0locale@2@A, _Strcoll, _Xtime_get_ticks, ?_Getcat@?$ctype@D@std@@SA_KPEAPEBVfacet@locale@2@PEBV42@@Z, ?tolower@?$ctype@D@std@@QEBADD@Z, ??1facet@locale@std@@MEAA@XZ, ??0facet@locale@std@@IEAA@_K@Z, ?_Decref@facet@locale@std@@UEAAPEAV_Facet_base@3@XZ, ?_Incref@facet@locale@std@@UEAAXXZ, ?_Getcoll@_Locinfo@std@@QEBA?AU_Collvec@@XZ, ??1_Locinfo@std@@QEAA@XZ, ??0_Locinfo@std@@QEAA@PEBD@Z, _Query_perf_frequency, ?uncaught_exceptions@std@@YAHXZ, _Query_perf_counter, ?_Osfx@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAXXZ, ?setstate@?$basic_ios@DU?$char_traits@D@std@@@std@@QEAAXH_N@Z, ?widen@?$basic_ios@DU?$char_traits@D@std@@@std@@QEBADD@Z, ?sputc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAAHD@Z, ?sputn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAA_JPEBD_J@Z, ?flush@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@XZ, ??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@_K@Z, ?good@ios_base@std@@QEBA_NXZ, ?_Xbad_function_call@std@@YAXXZ, ?_Throw_Cpp_error@std@@YAXH@Z, _Mtx_lock, _Cnd_do_broadcast_at_thread_exit, _Thrd_detach, _Mtx_unlock, ?_Random_device@std@@YAIXZ, ?pbase@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEBAPEADXZ, ?_Ipfx@?$basic_istream@DU?$char_traits@D@std@@@std@@QEAA_N_N@Z, ??0?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAA@XZ, ?sbumpc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAAHXZ, ?snextc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAAHXZ, ??0?$basic_ios@DU?$char_traits@D@std@@@std@@IEAA@XZ, ?eback@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEBAPEADXZ, ?gptr@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEBAPEADXZ, ?pptr@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEBAPEADXZ, ?egptr@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEBAPEADXZ, ?epptr@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEBAPEADXZ, ??0?$basic_iostream@DU?$char_traits@D@std@@@std@@QEAA@PEAV?$basic_streambuf@DU?$char_traits@D@std@@@1@@Z, ??1?$basic_ios@DU?$char_traits@D@std@@@std@@UEAA@XZ, ??1?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAA@XZ, ?_Lock@?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAAXXZ, ?_Unlock@?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAAXXZ, ?showmanyc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JXZ, ?uflow@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAHXZ, ?xsgetn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JPEAD_J@Z, ?xsputn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JPEBD_J@Z, ?setbuf@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAPEAV12@PEAD_J@Z, ?sync@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAHXZ, ?imbue@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAXAEBVlocale@2@@Z, ??5?$basic_istream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@AEAH@Z, ??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@H@Z, ??1?$basic_iostream@DU?$char_traits@D@std@@@std@@UEAA@XZ, ??Bios_base@std@@QEBA_NXZ, _Cnd_signal, _Thrd_id, _Thrd_join, ??0?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAA@PEAV?$basic_streambuf@DU?$char_traits@D@std@@@1@_N@Z, ??1?$basic_ostream@DU?$char_traits@D@std@@@std@@UEAA@XZ, ??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@P6AAEAVios_base@1@AEAV21@@Z@Z, ?id@?$codecvt@DDU_Mbstatet@@@std@@2V0locale@2@A, ?getloc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEBA?AVlocale@2@XZ, ?_Init@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAAXXZ, ??0?$basic_istream@DU?$char_traits@D@std@@@std@@QEAA@PEAV?$basic_streambuf@DU?$char_traits@D@std@@@1@_N@Z, ?unshift@?$codecvt@DDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEAD1AEAPEAD@Z, ?_Getcat@?$codecvt@DDU_Mbstatet@@@std@@SA_KPEAPEBVfacet@locale@2@PEBV42@@Z, ?in@?$codecvt@DDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEBD1AEAPEBDPEAD3AEAPEAD@Z, ?out@?$codecvt@DDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEBD1AEAPEBDPEAD3AEAPEAD@Z, ??1?$basic_istream@DU?$char_traits@D@std@@@std@@UEAA@XZ, ?read@?$basic_istream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@PEAD_J@Z, ?always_noconv@codecvt_base@std@@QEBA_NXZ, _Tolower, _Toupper, ??1ctype_base@std@@UEAA@XZ, ??0ctype_base@std@@QEAA@_K@Z, ?_Getctype@_Locinfo@std@@QEBA?AU_Ctypevec@@XZ, ??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@G@Z, ?_Winerror_map@std@@YAHH@Z, ?_Syserror_map@std@@YAPEBDH@Z, ?write@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@PEBD_J@Z, ?_Fiopen@std@@YAPEAU_iobuf@@PEB_WHH@Z, ?_Xinvalid_argument@std@@YAXPEBD@Z, ?setprecision@std@@YA?AU?$_Smanip@_J@1@_J@Z, ??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@N@Z, ?clear@?$basic_ios@DU?$char_traits@D@std@@@std@@QEAAXH_N@Z, ?sgetc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAAHXZ

**IMM32.dll (4):** ImmSetCompositionWindow, ImmGetContext, ImmReleaseContext, ImmSetCandidateWindow.

**D3DCOMPILER_47.dll (1):** D3DCompile.

**bcrypt.dll (1):** BCryptGenRandom.

**ntdll.dll (1):** RtlInitUnicodeString. (Only ntdll import in the descriptor table.)

**VCRUNTIME140_1.dll (1):** __CxxFrameHandler4.

**VCRUNTIME140.dll (22):** __std_exception_destroy, __std_exception_copy, __std_terminate, strstr, __std_type_info_destroy_list, __current_exception_context, __current_exception, wcschr, memchr, strrchr, __RTDynamicCast, memset, memmove, memcpy, memcmp, _CxxThrowException, __std_type_info_name, _purecall, __C_specific_handler, __RTtypeid, __std_type_info_compare, strchr.

**api-ms-win-crt-stdio-l1-1-0.dll (33):** _get_stream_buffer_pointers, _fseeki64, fsetpos, ungetc, setvbuf, fgetpos, _write, _fileno, fgetc, fputc, _close, setbuf, __stdio_common_vfprintf, fputs, fopen, _lseeki64, feof, freopen_s, fgets, _wopen, ftell, __stdio_common_vsprintf_s, _kbhit, __stdio_common_vsscanf, fread, __stdio_common_vsprintf, _wfopen, fwrite, _read, fseek, fclose, fflush, __acrt_iob_func.

**api-ms-win-crt-heap-l1-1-0.dll (7):** _callnewh, free, realloc, calloc, _aligned_free, _aligned_malloc, malloc.

**api-ms-win-crt-utility-l1-1-0.dll (2):** rand, qsort.

**api-ms-win-crt-string-l1-1-0.dll (23):** strlen, strcpy, wcslen, wcsncmp, wcsncpy, wcspbrk, toupper, strpbrk, isalnum, islower, strncmp, strcmp, isblank, _wcsdup, isspace, strncat, strcspn, _strdup, strcpy_s, strspn, isalpha, tolower, strncpy.

**api-ms-win-crt-convert-l1-1-0.dll (10):** atof, wcstombs, strtoull, strtol, mbrtowc, strtod, atoi, strtoll, strtof, strtoul.

**api-ms-win-crt-runtime-l1-1-0.dll (20):** _invalid_parameter_noinfo, exit, _initterm_e, abort, _beginthreadex, terminate, _errno, _initterm, _cexit, __sys_errlist, _crt_atexit, _execute_onexit_table, _register_onexit_function, _initialize_onexit_table, _initialize_narrow_environment, _configure_narrow_argv, _seh_filter_dll, __sys_nerr, _invalid_parameter_noinfo_noreturn, strerror.

**api-ms-win-crt-filesystem-l1-1-0.dll (7):** _unlink, remove, _fstat64, _wstat64, _unlock_file, _fullpath, _lock_file.

**api-ms-win-crt-math-l1-1-0.dll (34):** cosf, cos, ldexp, ceilf, ceil, _dsign, atan2f, exp, round, atan2, floor, cosh, modf, atan, asin, pow, log, fmod, fmodf, log10, log2, acosf, acos, floorf, powf, sin, sinf, sinh, sqrt, frexp, sqrtf, tan, tanh, _fdopen.

**api-ms-win-crt-time-l1-1-0.dll (4):** _gmtime64_s, _gmtime64, strftime, _time64.

**api-ms-win-crt-environment-l1-1-0.dll (1):** getenv.

**api-ms-win-crt-locale-l1-1-0.dll (5):** setlocale, ___lc_collate_cp_func, ___lc_codepage_func, localeconv, ___lc_locale_name_func.

**api-ms-win-crt-conio-l1-1-0.dll (1):** _getch.

## Exports, bound, delay

- Export directory (DataDirectory[0]): RVA 0, size 0. pefile: no export directory. **Zero exports.**
- Bound import (DD[11]): 0. Delay import (DD[13]): 0.
- Present in .rdata: Debug directory (DD[6]) at 0x48EAC0, TLS directory (DD[9]) at 0x48EB00, Load Config (DD[10]) at 0x48E980.

## Pointer / RTTI cross-check summary

- 9,250 VA->.text (matches Gap 9b).
- 325/432 text runs have a COL prefix; the 3,705-slot run at 0x3EC030 does not.
- 463 TD vs 364 relaxed COL: unresolved.

## Open items (not verified here)

1. 817 descriptors: not found. Source of that number unknown from this run.
2. COL vs TD gap (364 vs 463): TDs with no COL (e.g. referenced only by typeid/catch) would explain some of it; not tested.
3. Role of the 3,705-slot pointer table at 0x3EC030 and of the 107 text runs without a COL prefix: not established.
4. MSVCP140 names not demangled.
5. Ordinal-to-name map for WS2_32 uses this host's ws2_32.dll; not byte-verified against Potassium's runtime host.
6. Potassium Plan spec says "1 export"; binary has 0. Plan needs correcting.
7. Non-pointer .rdata content (about 100k qwords) is not individually classified beyond "other".
