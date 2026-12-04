# F85 — CreateFileMappingW / MapViewOfFile / shared memory

**Binary:** `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll`
(SHA256 `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233`, 10,548,736 B)

**Scope:** locate every shared-memory / file-mapping API Potassium uses and identify their purpose (loader IPC? UI IPC?).

## 0. Headline

**Potassium does NOT use shared memory for IPC.** Zero call sites, zero IMPORT entries, zero FNV-1a hash hits for any `CreateFileMapping*` / `MapViewOfFile*` / `OpenFileMapping*` / `UnmapViewOfFile` / `FlushViewOfFile` / `Nt*Section` / `Zw*Section` API. The posture is consistent with loader↔runtime IPC done via direct memory writes after manual-map (Fork F11 finding), not shared sections.

## 1. Method

1. Load full file bytes.
2. Build XOR-0xC4 decoded parallel buffer (Potassium's `.rdata` string obfuscation, per F07/F11/F13/F19).
3. For each candidate API name search both buffers for plain ASCII.
4. For each candidate compute FNV-1a 32-bit hash (seed `0x811C9DC5`, prime `0x01000193`, per F15) and search both buffers for the hash as little-endian u32 (Potassium's hash-based import resolver, per F14/F15).
5. Byte-cite every hit against raw file offsets read this session.

Scanner script retained at `scratchpad/f85_scan.py` (session scratch).

## 2. Scan results

| API | Plain ASCII | XOR-C4 ASCII | FNV-1a hash (raw) | FNV-1a hash (XOR-C4) |
|---|---|---|---|---|
| CreateFileMappingW | — | — | — | — |
| CreateFileMappingA | — | — | — | — |
| CreateFileMapping2 | — | — | — | — |
| MapViewOfFile | — | — | — | — |
| MapViewOfFileEx | — | — | — | — |
| OpenFileMappingW | — | — | — | — |
| OpenFileMappingA | — | — | — | — |
| UnmapViewOfFile | — | — | — | — |
| FlushViewOfFile | — | — | — | — |
| NtCreateSection | — | — | — | — |
| NtMapViewOfSection | — | — | — | — |
| ZwMapViewOfSection | — | — | — | — |
| NtOpenSection | — | — | — | — |
| ZwOpenSection | — | — | — | — |
| NtExtendSection | — | — | — | — |
| NtQuerySection | — | — | — | — |
| CreateMutexW | — | — | — | — |
| OpenMutexW | — | — | — | — |
| CreateEventW | — | **file off 0x4D9E78** | — | — |
| OpenEventW | — | — | — | — |
| WaitForSingleObject | — | — | — | — |
| **WaitForSingleObjectEx** | — | **file off 0x4DC4EE** | — | — |
| ReleaseSemaphore | — | — | — | — |

Only two sync-primitive names appear, both in Potassium's XOR-C4'd import-name table in `.rdata`. **Neither is a shared-memory API.**

## 3. Byte-cite evidence

### 3.1 `WaitForSingleObjectEx` — file off `0x4DC4EB` (name starts after 2-byte hint)

```
RAW: 81 BC 93 C4 EF C2 93 A5 AD B0 82 AB B6 97 AD AA A3 A8 A1 8B A6 AE A1 A7 B0 81 BC C4
DEC: 45 78 57 00 2B 06 57 61 69 74 46 6F 72 53 69 6E 67 6C 65 4F 62 6A 65 63 74 45 78 00
     "ExW\0"  ".+" h06 " W  a  i  t  F  o  r  S  i  n  g  l  e  O  b  j  e  c  t  E  x \0"
```

Preceded by tail `"ExW\0"` of the prior entry (`CreateEventExW` or similar); `0x2B 0x06` are the IMPORT hint word (ordinal `0x062B`); then `WaitForSingleObjectEx\0`.

### 3.2 `CreateEventW` — file off `0x4D9E78` (name starts after preceding entry)

```
RAW: A5 A3 A1 85 C4 C4 1A C4 87 B6 A1 A5 B0 A1 81 B2 A1 AA B0 93
DEC: 61 67 65 41 00 00 DE 00 43 72 65 61 74 65 45 76 65 6E 74 57
     " a  g  e  A \0\0" h00DE " C  r  e  a  t  e  E  v  e  n  t  W"
```

Tail `"ageA\0"` (previous entry `GetMessageA`/`GetSystemDefaultLangID`-style), hint `0x00DE`, then `CreateEventW`.

Both bytes read directly from file this session via `[System.IO.File]::OpenRead` → `BinaryReader.ReadBytes`, offsets confirmed by re-running under the Python scanner.

## 4. What this means for Potassium's architecture

### 4.1 Loader↔runtime IPC

Fork F11 established that the IAT lazy resolver lives in `loader.exe`, not in `runtime.dll`'s `.text`. Loader manual-maps the runtime DLL into the Roblox process, walks its XOR-C4'd IMPORT dir in-memory, fills IAT slots, then invokes DllMain.

With zero shared-memory primitives in the runtime, loader→runtime communication is done by **direct memory writes before DllMain fires**:
- Loader allocates runtime pages.
- Loader patches runtime globals (config struct, callback pointers, resolved IAT) directly at known RVAs.
- Loader hands off control to DllMain.
- Runtime reads its already-populated globals.

No `CreateFileMappingW` round-trip needed because loader and target process do not need to synchronize via kernel objects — loader IS the one writing into target.

### 4.2 Runtime↔UI IPC

Fork F07 found mbedTLS v3.6.2 + libcurl statically linked; also ix WebSocket (via Madium-parity inspection). Fork F18 found 11 `_beginthreadex` sites (classic C++ worker threads, no CreateThread).

UI (presumed external Potassium panel) communicates with runtime via **network loopback**: either libcurl HTTP(S) client inside runtime hitting UI's local server, or ix WebSocket. Not shared memory.

### 4.3 CreateEventW + WaitForSingleObjectEx usage

Pure intra-process synchronization: the worker-thread pool (F18) likely uses these for idle-wait / wake-on-task. Classic `_beginthreadex` + manual-reset event + wait loop. No cross-process role.

## 5. Phase C implications

- **Do NOT add `CreateFileMappingW` / `MapViewOfFile` to the runtime import set.** Posture tell — our clone should match.
- Loader needs full write access to runtime's address space anyway (manual-map), so IPC-via-direct-write is already available.
- If a cross-process control channel is required (Tauri UI → runtime), reuse Potassium's approach: WebSocket (ix) or HTTP (libcurl) over loopback. CorvusExec already has `corvus_external/` + Tauri IPC — keep it on the `tauri-ipc` existing channel, do not add shared-memory APIs.
- Keep `CreateEventW` + `WaitForSingleObjectEx` for intra-process worker-thread sync — they are the only kernel sync primitives Potassium exposes, matching them is zero-cost posture alignment.

## 6. Non-overlap with other forks

- Fork A (PE structure) — IMPORT descriptor layout; this fork decoded specific names within the XOR-C4'd Name RVAs.
- Fork F18 (thread spawning) — 11 `_beginthreadex` sites; this fork shows the sync primitives those worker threads use.
- Fork F19 (Windows API fingerprint) — 484 IAT slots; this fork drills into the sync/shared-memory subset and confirms zero shared-memory surface.

## 7. Verdict

Potassium.dll — zero shared-memory API usage. Loader IPC = direct post-map writes. UI IPC = network loopback (not scanned here). Only sync primitives present are `CreateEventW` + `WaitForSingleObjectEx`.

Phase C posture: clone matches by using exactly the same two sync primitives for worker-thread wake, and does not import any file-mapping API.

— F85 end. Binary not held open (session already closed by other forks; this one used filesystem reads).
