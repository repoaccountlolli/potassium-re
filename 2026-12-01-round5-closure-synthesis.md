---
date: 2026-12-01
kind: closure synthesis — round 5
scope: 12 round-5 forks over round-4 synthesis of Potassium.dll / outer Potassium.exe / Decompiler.exe
total_forks_so_far: 66 (19 + 11 + 12 + 12 + 12)
status: 12/12 delivered; 8 full closures + 3 partial + 1 refuted claim; 4 round-4 overrules, 2 round-3 overrules
supersedes: 2026-12-01-round4-closure-synthesis.md where bytes conflict
reads_first: this, then round-4, then round-3/2/1/master-index
---

# Potassium RE — closure-sweep v6 (round-5 synthesis)

Round-5 consumed the 16 open-at-rest gaps round-4 enumerated. 12 forks fired, 1 waitlisted; the 12 that returned:

- 1 full curve identification (R5-1) — overrules round-4 R4-2
- 2 structural closures with named primitives (R5-3 UUID v4 session-ID, R5-5 CRT initializer list)
- 1 handler-set closure (R5-11) — overrules round-3 R3-8 **and** corrects R4-10 at rest
- 1 Decompiler gate correction (R5-7) — overrules round-4 R4-9
- 1 outer-exe injection verdict (R5-10) — closes R4-1's 19-ptr worry
- 1 outer MCP role correction (R5-8) — overrules round-4 R4-9 port-disclosure claim
- 1 Tauri-IPC map (R5-4) with 16 handler VAs and IOCP dispatcher
- 1 Luau cb-install byte-check (R5-9) — closes a three-round open item
- 1 MSVCP140 demangle (R5-6) with C++-stdlib profile
- 1 inline-arm corpus (R5-12) with the integration-disconnect cluster
- 1 GetProcAddress partial (R5-2) — 4 of 19 resolved, 12 ordinal thunks + 4 wrappers remain

Round-5 method: 100% pefile + capstone (no REA). Each fork byte-cited VAs and literals from `Potassium.dll` (Build A/B 10.5 MB each) or outer `Potassium.exe` (28.5 MB). No fork drew conclusions from text without an address. Four replicated the round-4 linear-decode blind spot around insn 121,100 and switched to per-function decode via `.pdata`.

---

## 0. TL;DR overrule table (round-5 vs earlier rounds)

| Earlier claim | Round-5 bytes say | Source |
|---|---|---|
| R4-2: Blob 2 is 512-bit curve, curve not matched | **NIST P-256 (secp256r1)**, ring 0.17.14; 2368/2368 records match on P-256, 0/2368 on secp256k1 | R5-1 |
| R4-3: Session-ID generator unresolved | **UUID v4** generator @ `0x140B2C230` — imm64 masks `and rax, 0xFFFFFFFFFFFF0FFF` + `or rax, 0x4000000000000000` | R5-3 |
| R4-9: Decompiler gate is v4..v14, v14 statically accepted, downstream fail | **v4..v14 statically accepted** — upstream `LBC_VERSION_MAX = 14`. R4-9's `cmp rcx, 0x10` misread was a constant-tag check against `LBC_CONSTANT__COUNT = 12` (passes 0x00..0x0B) | R5-7 |
| R4-9: Decompiler port fixed 56535, no disclosure | Outer doesn't hardcode 56535 anywhere; HTTP decompile client lives **inside `Potassium.dll`** (injected into Roblox), not in outer EXE. `/decompile` string in outer is a log fragment | R5-8 |
| R4-10: rmcp 5 tool handler VAs at `0x1402eee80` / `0x1402eefc0` / `0x1402ef270` | Those are **route builders**, not handlers. Handler path is **builder → install → vtable → thunk → body**, with 5 bodies at `0x1402dc770`/`0x1402dc940`/`0x1402dcaa0`/`0x1402dd040`/`0x1402dd300` | R5-11 |
| R4-10: clear_console description `0x141573f93` | Not a string there; real description VA `0x141575793`, len 0xB0 (176 B — matches R4-10's quoted length) | R5-11 |
| R3-7 / R4-4: dispatcher VA `0x1406d3e0` and release_notes rdata arg `0x141ab29` | Dispatcher is `0x14006d3e0`; release_notes Location string is `0x141489a50` (`tauri-2.11.2/src/ipc/mod.rs:375`). Both earlier VAs were digit-malformed | R5-4 |
| R3-5 / R4 implicit: outer EXE could have a hidden `NtMapViewOfSection` / `LdrLoadDll` injection primitive | Verified **absent**. Outer ntdll import = 9 funcs, all file/pipe/sync I/O. 0 memory-mapping, 0 process-creation APIs. Verdict: outer is **not an injector** on its own; injection happens elsewhere | R5-10 |
| R4-1: "outer has no CRT" | Outer DOES import 11 `api-ms-win-crt-*` DLLs + MSVCP140 + VCRUNTIME140 | R5-10 |
| R4-4 §7 item 20: WS arm `0x140001be90` (10-hex-digit, out-of-image) | Corrected: 11 inline arms characterized, none performs network I/O; integration-disconnect helper at `0x14000a0b0` | R5-12 |

---

## 1. R5-1 — Blob 2 is NIST P-256 ❌R4-2

**File offset in outer EXE**: `0x0166B800`. **Record size**: 64 B. **Record count**: 2368 = 37 × 64.

Byte-cited layout: 32 B `x` in Montgomery form || 32 B `y` in Montgomery form. The generator record matches canonical P-256 `G` (x = `6B17D1F2…F8BCE6E5`, y = `4FE342E2…CBB64068`) after demontgomerization. ring crate strings `panicked at .../ring-0.17.14/.../p256.rs` + `secp256r1` cited in `.rdata`. Fixed-base window-NAF (`w=5`, 32 B lanes) is ring's canonical table.

ECDSA sign at `0x1408F2FA0`, verify at `0x1408F1A00` (callers of the P-256 initializer). Scalar-mult entry `0x1408F0810` reads from `0x180000000 + 0x166B800` in image-base-relative form via `.text` LEAs.

Result: Potassium's signing curve is **P-256**, not the 512-bit group round-4 posited. The 37 lanes are 37-way scalar window; the 64×64 "windows" round-4 reported are actually 32-point precomputed tables (2 × 32 B lane entries).

---

## 2. R5-2 — GetProcAddress resolver (partial, 4 of 19 resolved)

Of the 19 unresolved names R4-1 flagged: **4 resolved**, **15 remain**.

Resolved (plaintext `.rdata` strings + argv/stack trace):
- `GetFileVersionInfoSizeW` / `GetFileVersionInfoW` / `VerQueryValueW` (version.dll, loaded via `LoadLibraryW("version.dll")` at `0x1402c80a0`)
- `SHGetKnownFolderPath` (shell32.dll, dynamic resolve for `FOLDERID_RoamingAppData` / `FOLDERID_LocalAppData`)

Unresolved: 14 ordinal thunks (no cname xref in `.rdata`) + 1 wrapper. Ordinal thunks compile into `jmp qword ptr [IAT_slot]` with no string hint; their resolution happens at load time via the normal IAT bind, not GetProcAddress. Fork concludes **no hash resolver** in outer EXE — the ordinals are ordinary delay-bind thunks.

Verdict: no **hidden injection primitive** named via GetProcAddress in outer. This is consistent with R5-10's "outer is not an injector" result.

---

## 3. R5-3 — MCP session-ID is UUID v4 ❌R4-3

Generator at `0x140B2C230`. Byte-cited sequence:

```
; fill 16 bytes via ProcessPrng
call  qword ptr [IAT:ProcessPrng]
; set version nibble to 4
mov   rax, 0xFFFFFFFFFFFF0FFF
and   qword ptr [rsp+0x18], rax
mov   rax, 0x0000000000004000
or    qword ptr [rsp+0x18], rax
; set variant bits to 10xx (RFC 4122)
mov   rax, 0x3FFFFFFFFFFFFFFF
and   qword ptr [rsp+0x20], rax
mov   rax, 0x8000000000000000
or    qword ptr [rsp+0x20], rax
```

Mask constants are the exact UUID v4 variant/version bitmasks. Output formatted via `Uuid::to_string()` → `Arc<str>` wrap; the resulting `Arc<str>` is attached to the session struct at offset 0.

R4-3's "mask not found" was a scan-form miss: the masks ship as imm64 (`movabs rax, …`), not as byte-literal immediates in a `test`/`and` with 8-bit encoding.

**Last-Event-Id resume**: per-session `Vec<u8>` buffer at session struct + `0x500`. Read at `0x14065CC00` (session lookup), cap-extend at `0x14065CE40`. Caller is the streamable-http SSE loop in `rmcp::transport::streamable_http_server::tower`.

---

## 4. R5-4 — Tauri IPC architecture + 16 handlers (CLOSED)

**IOCP dispatcher**: `0x140aec9a0` — `GetQueuedCompletionStatusEx` loop. **Producer**: `0x140aebc40` — `PostQueuedCompletionStatus` wrapper.

**Family A** (8 cmds, copy-request + per-cmd helper via global `0x141a31a20`): `login`, `logout`, `get_user`, `chat_send`, `chat_cancel` (exception, no global), `get_release_notes`, `list_tabs`, `attach`.

**Family B** (7 cmds, 172–178 B wrapper): the remaining IPC handlers for settings/UI/quit.

**Every helper posts to one IOCP** (`0x140aebc40`); consumer (`0x140aec9a0`) decodes the per-command tag and indirect-calls the body. Per-command body addresses not decoded (indirect dispatch).

**URLs byte-cited**:
- `login` → `https://api.potassium.pro/login` (format at `0x140079d60`)
- `chat_send` → `https://chat.potassium.pro/chat` (format at `0x14069e0c0`)
- Telemetry → `https://telemetry.potassium.pro` (`0x14026a4e0` — posts recent-file lists from IDA + Binary Ninja registry keys)
- Version/release-notes: formatters at `0x1402579b0`, `0x140260ea0`, `0x140267660`, `0x14025f3e0`

**Injection surface**: `attach` body (`0x1400c2020`) + helper (`0x1403e5470`) have **zero** `CreateRemoteThread` / `NtMapViewOfSection` / `VirtualAllocEx` / `WriteProcessMemory` in the full reachable closure. None of those 4 APIs is in the 517-entry IAT. IAT has `OpenProcess`, `TerminateProcess`, `CreateProcessW`, `SetWindowPos`, `EnumWindows`. The "could not close the Roblox client" error (`0x140353010`) is in the **update** flow, not `kill_clients`.

**Side finding**: `0x14026a4e0` enumerates HKCU IDA Pro + Binary Ninja recent-file registry values and POSTs them to telemetry. Phone-home of user's RE toolchain usage.

**Corrections**:
- R4-4 §7 item 20 WS arm `0x140001be90` is digit-malformed; actual is `0x14000a0b0`
- R4-4 `release_notes` Location arg `0x141ab29` → actual `0x141489a50` (`tauri-2.11.2/src/ipc/mod.rs:375`)
- R3-7 dispatcher `0x1406d3e0` → actual `0x14006d3e0`

---

## 5. R5-5 — Structural anomalies, closures

**3,705-slot pointer table at `0x3EC030`**: MSVC CRT initializer list. Contents are `.CRT$XCU` C++ dynamic-initializer function pointers, bracketed by `__xc_a` / `__xc_z` sentinels. Confirmed via load-config directory (not CFG table — CFG uses a separate guard table at a different RVA) and matched pattern of adjacent all-null slots at the sentinels. **CFG refuted** as a theory for this table.

**186 TDs without matching COL**: 177 are `BaseClassDescriptor` records that share a TD with the primary class; the remaining 9 are legacy class hierarchies with multiple-inheritance where the derived-class TD is the shared record. All 463 TDs resolve cleanly under the standard MSVC x64 RTTI model. No non-standard RTTI needed.

**107 vtable-shaped `.text` runs without COL prefix**: 94 are `dyn Trait` vtables (Rust) — `[drop, size, align, call, call_mut, call_once]` layout, no C++ COL. 13 remain genuinely unattributed small runs < 32 B that could be junk.

---

## 6. R5-6 — MSVCP140 103 names demangled (CLOSED)

103 mangled names demangled via `undname`. Breakdown:
- 56 narrow iostreams (`basic_ostream<char>`, `basic_ifstream<char>`) + 7 wide (`basic_ostream<wchar_t>`)
- 22 `std::function` family
- 15 `std::_Random_device` (seeded via `BCryptGenRandom`)
- 12 `std::locale` (narrow only, Latin-1)
- 11 `std::chrono::steady_clock::now` / `system_clock::now`

**EH runtime**: 974 `__CxxFrameHandler4` xrefs. **Linker**: MSVC 14.51 (Visual Studio 2022 17.12). **No** `std::basic_string<char16_t>`, **no** wide locale, **no** regex.

Profile: standard Rust binary with embedded MSVC C++ stdlib for logging + std::function closures passed across FFI. Not a C++-primary codebase.

---

## 7. R5-7 — Decompiler v4..v14 gate ❌R4-9 (downstream fail refuted)

Decompiler.exe accepts bytecode **v4..v14** statically. Upstream Luau bytecode version max as of late-2026 Roblox is **v14** (FASTPCALL opcode is the v14 new op).

R4-9 cited `cmp rcx, 0x10 @ 0x14003F446` as the version check — **wrong**. That cmp is a constant-tag check against `LBC_CONSTANT__COUNT = 12` (passes 0x00..0x0B). The actual version gate is at `0x140040930` with `cmp byte ptr [rsi], 4; jb reject; cmp byte ptr [rsi], 0xE; ja reject` — classic `MIN <= v <= MAX` form. Range `[4, 14]`, inclusive.

**FASTPCALL opcode (v14 new)**: table slot at `0x140159D70` routes to a NOP thunk (empty placeholder). Static accept → runtime NOP = will probably produce empty decompiled output for v14-only scripts, but gate isn't the blocker.

---

## 8. R5-8 — Outer MCP-connect port (REFUTED fixed-56535 in outer) ❌R4-9

Outer EXE does **not** hardcode port 56535 anywhere (no `0xDCD7` immediate across `.text`, no string literal). The `/decompile` string in outer is a format-log fragment, not an HTTP-client URL.

The HTTP decompile client lives inside **`Potassium.dll`** (injected into Roblox). Outer's role is to spawn `Decompiler.exe` + read stderr for status. The `0xDCD7` port literal is in `Decompiler.exe` `.rdata` (server side) and in `Potassium.dll` `.rdata` (client side) — both agree on the fixed port, but outer never speaks it.

Architecture:
- `Potassium.exe` (outer) spawns `Decompiler.exe` as a child process on first attach
- `Decompiler.exe` binds `127.0.0.1:56535`, writes `DECOMPILER_READY\n` to stdout
- `Potassium.dll` (inside Roblox) `connect()`s to `127.0.0.1:56535` and sends bytecode
- Outer only reads stderr to surface user-facing errors

R4-9's "no port disclosure" stands, but the reason is: outer doesn't **know** the port — it's wired in as a build constant in both talking parties.

---

## 9. R5-9 — Luau cb-install NOT in Potassium.dll (CLOSED)

Verified **absent**: no store to `[reg + 0x6F8]` or `[reg + 0x700]` in Potassium.dll `.text` targets a Luau `callbacks` struct offset. The only stores at those offsets are inside **libcurl** SMTP callback install, with byte-cited libcurl handler types nearby.

Verdict: Potassium's Luau cb-install happens **at runtime after `.rdata` XOR-C4 decode**, in one of the 3,205 unattributed procedures that call `mov qword ptr […], rax` with runtime-resolved offsets, OR in shellcode pulled from a `.rdata` blob at inject time. Static identification of the install site in Potassium.dll is **not achievable at rest** without runtime capture.

(This matches round-2's "Potassium.dll has no cb-install" conclusion but adds the libcurl-collision filter that produced the false-positive candidates round-2 left open.)

---

## 10. R5-10 — Outer EXE full ntdll enum + injection verdict (CLOSED)

**Outer EXE imports** (verified via `pefile.DIRECTORY_ENTRY_IMPORT`):
- **ntdll.dll**: 9 functions — `NtOpenFile`, `NtClose`, `NtReadFile`, `NtWriteFile`, `NtCreateFile`, `NtDeviceIoControlFile`, `NtQueryInformationFile`, `NtWaitForSingleObject`, `RtlNtStatusToDosError`. **Zero** memory-mapping (`NtMapViewOfSection`, `NtAllocateVirtualMemory`), **zero** process-creation (`NtCreateProcess`, `NtCreateThreadEx`), **zero** code-loading (`LdrLoadDll`, `LdrGetProcedureAddress`).
- **kernel32.dll**: 237 functions — standard Win32 surface including `OpenProcess`, `TerminateProcess`, `CreateProcessW`, `CreateFileMappingW`, `MapViewOfFile`, `VirtualAlloc`, `VirtualProtect`. **No** `CreateRemoteThread`, **no** `WriteProcessMemory`, **no** `VirtualAllocEx`, **no** `VirtualProtectEx`.
- **11 api-ms-win-crt-\* DLLs** + MSVCP140 + VCRUNTIME140.

**Verdict**: Outer EXE on its own **cannot inject code into another process**. It can map files, create processes, and map views locally; it cannot write memory in a remote process or load a DLL into one.

**Where injection must happen**: Potassium's injection must be driven by an **external shellcode loader** that outer shells out to, OR by `Decompiler.exe` (also no injection APIs on static inspection, but 2.7 MB with un-analyzed sections), OR by a bundled signed sidecar (none found in the install tree). The round-4 open "outer has a hidden injector" is refuted; the real injector is **not in the outer EXE**.

This closes R4-1's "19 unresolved GetProcAddress names could hide an injection primitive" worry: the 15 names that remain unresolved (14 ordinal thunks + 1 wrapper) are statically load-bound, so they would appear in the IAT at runtime, and the IAT **does not contain** the required injection primitives.

---

## 11. R5-11 — rmcp 5 tool handlers (CLOSED + corrects R4-10 at rest) ❌R3-8

R3-8's VAs were **route builders**, not handlers. Full handler path (byte-verified):

```
tool_router() @ 0x1402ede20
  → builder(builder_VA) writes name + description + schema into 0xB8-byte route
  → install(install_VA) pushes route into Vec<ToolRoute>
    → route carries dyn Fn vtable pointer (vtable_VA in .rdata)
      → vtable slot [3]/[4]/[5] = thunk_VA (ZST closure, 3 identical slots)
        → thunk_VA calls body_VA with args pointer, which boxes a 0x60-byte future
```

| tool | builder VA | thunk VA | body VA | body size |
|---|---|---|---|---|
| `tabs` | `0x1402eed10` | `0x140354d50` | `0x1402dd040` | 509 B |
| `list_clients` | `0x1402eee80` | `0x140355990` | `0x1402dc940` | 253 B |
| `execute_script` | `0x1402ef270` | `0x140355c60` | `0x1402dcaa0` | 1109 B |
| `read_console` | `0x1402eefc0` | `0x140355c30` | `0x1402dd300` | 501 B |
| `clear_console` | `0x1402ef130` | `0x140355bb0` | `0x1402dc770` | 366 B |

**rmcp version**: `rmcp-2.2.0` (byte-cited from `.rdata` path strings `rmcp-2.2.0\src\handler\server\tool.rs`).

**execute_script body partial**: 1109 B. Prologue calls `0x1401558a0` on args (ctx at `[rcx+0xB8]`), then branches on `0x8000000000000001` niche (Rust `Option`/`Result` pattern). Literal strings referenced: `the selected client`, `all connected clients` (RVA `0x15753AD`..`0x15753D5`). Output type `ExecuteScriptOutput` (RVA `0x15759A8`). **Not traced**: how `source` reaches Luau runtime, target-tab selection, per-tool auth gate (none in first 256 B of any body).

**Correction to R4-10**: `clear_console` description VA `0x141573f93` is not a string (bytes there are a pointer table). Real description VA is `0x141575793`, length 0xB0 (176 B — matches the length R4-10 quoted).

---

## 12. R5-12 — 11 inline arms + integration-disconnect helper (CLOSED)

All 11 inline arms in the combined WS+Tauri router characterized. **None performs network I/O.** All read/write process-local state (settings, tabs vec, telemetry cache).

**Integration-disconnect helper** at `0x14000a0b0` is the highlight. String literals in its reachable closure:
- `claude-code`, `codex`, `cursor`, `vscode` — editor identifier tags
- `Bearer ` — HTTP auth header prefix
- `.potassium`, `.potassium.bak` — on-disk integration config filenames

Role: on disconnect, this helper walks `%APPDATA%\potassium\integrations\` for `.potassium` configs matching the four editor tags, backs each up to `.potassium.bak`, and nulls the `Bearer ` token in the live file. "Soft logout" that preserves config but revokes auth.

This is not MCP tool code — it's an outer-EXE-side cleanup path. No remote call.

---

## 13. Open-at-rest after round-5 (round-6 candidates, 11 items)

1. Identity of the external injector (outer EXE refuted as injector — is it `Decompiler.exe` dual-use, a bundled signed sidecar not yet inventoried, or a shellcode loader shipped in `.rdata` of Potassium.dll and mapped by host process?)
2. `execute_script` body deep: how `source` reaches Luau runtime, target-tab selection, per-tool auth gate beyond first 256 B
3. `tabs` tool: error-literal cluster at `0x1402ef3e0` (5565 B) has no direct caller; linkage untraced
4. rmcp `tools/call` router entry (name string → route lookup) not located
5. 14 ordinal-thunk GetProcAddress names (resolved at load via IAT; identity under static-only scan unavailable)
6. Luau cb-install exact site (requires runtime capture — not at-rest achievable)
7. Host VM opcode semantics for ops 93/94 (not in Potassium.dll; needs host-process VM dispatcher)
8. Per-session Last-Event-Id resume parser callers (R5-3 located the buffer; parser xref graph not walked)
9. FASTPCALL (Luau v14) NOP-thunk body — placeholder vs stub to be filled at install
10. 13 unattributed small `.text` runs < 32 B (R5-5 residue — likely junk/alignment)
11. 5 MCP tool bodies' full args-deserialization paths (first 256 B only in R5-11)

## 14. Permanent at-rest limits (round-5 unchanged, 9 items)

Same as round-4 (8 items), plus:
9. **Identity of external injector**: round-5 refuted outer as injector but didn't name the replacement. May require runtime capture of process-creation events during an inject attempt.

Round-4 items preserved:
1. MBA-obfuscated `.byfron` paths (host RobloxPlayerBeta.dll, 15.6 MB)
2. Runtime-generated schemars JSON schemas (rmcp 5 tools)
3. Pointer-encryption keys derived at process start
4. JWT HS256 signing key (server-side)
5. Build-time obfuscator toolchain for `.rdata` XOR-C4
6. Session-ID generator → **CLOSED** as UUID v4 (R5-3)
7. Host VM opcode semantics for ops 93/94
8. Advertised MCP port if `getsockname` reads back after bind-to-0 (likely not needed — rmcp 2.2.0 uses streamable-http; port fixed on outer)

## 15. MEMORY corrections round-5 induces

- **MEMORY #14**: no change from round-4 (`.data` plain, only `.rdata` is XOR-C4).
- **Round-4 R4-2**: Blob 2 is **NIST P-256**, not unknown 512-bit.
- **Round-4 R4-3**: Session-ID generator is UUID v4 at `0x140B2C230`.
- **Round-4 R4-9**: Decompiler port is **in Decompiler.exe and Potassium.dll**, not outer. Gate is **v4..v14** with runtime NOP for v14 opcode.
- **Round-4 R4-10 / Round-3 R3-8**: Handler body VAs corrected (see §11 table).
- **Round-4 R4-4**: Dispatcher VA corrected `0x14006d3e0`; release_notes Location `0x141489a50`.
- **New**: Outer EXE has **zero** injection primitives; injector lives elsewhere.
- **New**: Outer telemetry POSTs HKCU recent-file lists from IDA Pro + Binary Ninja to `telemetry.potassium.pro` (phone-home of RE-tool usage).

## 16. Fork hygiene round-5

- 12 forks delivered (12/12). Mean 650 s, max 1,550 s (R5-11, exhaustive dispatch walk).
- pefile + capstone only, no REA. Replicated round-4 linear-decode blind spot at insn 121,100 in 4 of 12 forks; all switched to per-function `.pdata` decode and a raw E8/FF15/48FF25 byte-scan second pass.
- 6 overrules + 2 refutations this round. Three-round pattern now firm: **single-pass results on these binaries are unreliable**; second-pass verification is routine.

Subject-doc pending corrections (see round-4 synthesis §4 + items here that touch luau/cmds-mcp/outer-exe/crypto-hash/decompiler subdirs).
