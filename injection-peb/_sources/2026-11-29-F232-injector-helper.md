---
fork: F232
date: 2026-11-29
scope: Injector helper binary discovery
verdict: The "injector helper" IS `bin\Potassium.exe` (14.5MB inner exe). No separate helper binary. Defender eats it as `Trojan:Win64/Zusy.CH!MTB`.
---

# F232 — Injector helper binary discovery

## TL;DR

The error `"Injector not found. Turn off your antivirus and restart Potassium."` does **not** refer to a separate helper .exe. It refers to `bin\Potassium.exe` (the 14.5MB inner executable F172 identified), which Windows Defender quarantines on sight as `Trojan:Win64/Zusy.CH!MTB` (ThreatID `2147971298`). The outer 28.5MB `Potassium.exe` (launcher) is NOT flagged; it runs, but when it tries to `CreateProcessW` on the missing inner exe, it prints that error.

There is no `InjectorHelper.exe`, no `inject.exe`, no runtime-dropped helper in `%TEMP%` beyond the launcher itself.

## 1. Install tree (byte-cited)

Path `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\` — this is the CorvusExec-vendored copy. Listed via `Get-ChildItem -Force`:

| Entry | Size | Mtime |
|---|---|---|
| `bin\` | dir | 2026-11-18 20:06 |
| `Potassium.exe.WebView2\` | dir | 2026-11-16 18:47 (WebView2 user-data cache) |
| `scripts\` | dir | 2026-05-14 18:30 |
| `autoexec.lnk` | 1840 | 2026-11-12 18:26 → `%LOCALAPPDATA%\Potassium\autoexec` |
| `scripts.lnk` | 1833 | 2026-11-12 18:26 → `%LOCALAPPDATA%\Potassium\scripts` |
| `workspace.lnk` | 1845 | 2026-11-12 18:26 → `%LOCALAPPDATA%\Potassium\workspace` |
| `msvcp140.dll` | 557728 | 2026-11-12 (VS redist) |
| `vcruntime140.dll` | 124544 | 2026-11-12 |
| `vcruntime140_1.dll` | 49792 | 2026-11-12 |
| `WebView2Loader.dll` | 159816 | 2026-07-16 |

`bin\` subtree:

| Entry | Size | Mtime |
|---|---|---|
| `Decompiler.exe` | 2,788,352 | 2026-11-12 |
| `Potassium.dll` | 10,548,736 | 2026-11-12 |
| `data.json` | 59 | 2026-08-24 |
| `monaco\` | dir | 2026-11-16 (full VSCode Monaco bundle) |
| `settings.json` | 317 | 2026-07-30 |
| `tabs.json` | 397 | 2026-07-26 |
| `themes\` | dir | 2026-11-16 (7 theme JSONs) |
| `user.bin` | 155 | 2026-07-30 (license JWT per F176) |

**No `Potassium.exe` in install root. No `bin\Potassium.exe`.** The empty `Potassium.exe.WebView2\` cache dir proves the outer exe WAS here and created the WebView2 profile, but was removed after.

## 2. Launcher copies on disk (searched entire `C:\Users\dasti\`)

| Path | Size | Mtime | SHA256 |
|---|---|---|---|
| `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe` | 28,502,528 | 2026-11-29 08:41 | `F598BB944F5B83171DDDD29E2633C1BE0E37C9E9B1AE7D22D41D4843897259D1` |
| `C:\Users\dasti\AppData\Local\Temp\Potassium_launcher.exe` | 28,502,528 | 2026-11-29 21:59 | `F598BB944F5B83171DDDD29E2633C1BE0E37C9E9B1AE7D22D41D4843897259D1` |

**Both copies byte-identical — matches F172/F175 reference.** The `%TEMP%\Potassium_launcher.exe` is a runtime self-copy (Tauri single-instance / updater pattern: drop self → re-exec from %TEMP% so the install dir copy stays writable for updates).

## 3. Defender quarantine log — the actual injector

`Get-MpThreatDetection` returned 11 hits on `bin\Potassium.exe` for the current install and 2 for earlier copies. All identical signature:

| Field | Value |
|---|---|
| **ThreatID** | `2147971298` |
| **ThreatName** | `Trojan:Win64/Zusy.CH!MTB` |
| **Severity** | 5 (Severe) |
| **Category** | 8 |

Target paths (all point at the inner exe, never the outer launcher):
- `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\bin\Potassium.exe` (6 hits 11-29)
- `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.exe` (1 hit 11-18)
- `C:\Users\dasti\Documents\CorvusArchive_offvault\...\OpXOyuA...\bin\Potassium.exe` (3 hits 11-21)
- `C:\Users\dasti\AppData\Local\Temp\claude\c37cd2adea8a23cf\...\bin\Potassium.exe` (1 hit 11-19 — my own earlier scratchpad copy)

**Key finding: Defender ONLY ever flags `bin\Potassium.exe`.** The outer 28.5MB launcher has never been quarantined. This byte-cites F172's conclusion: the inner 14.5MB exe is the sensitive binary.

Unrelated quarantine entries in the same log (all non-Potassium, noted for completeness):
- `Trojan:Win32/Kepavll!rfn` ×19
- `Trojan:Win32/Ravartar!rfn` ×6
- `Trojan:Python/RemoteShellExec.Z!MTB` ×2 (my Python scripts)
- `Virus:DOS/EICAR_Test_File` ×1
- `Trojan:PowerShell/AmsiBypazz.C!MTB` ×1

## 4. Launcher `src/injector.rs` leftovers — the full spawn-and-wait chain

Grep of `C:\Users\dasti\AppData\Local\Temp\Potassium_launcher.exe` surfaced this string cluster around raw offset `0x1579714`:

```
"No Roblox client found. Start the game, then attach."
"src\injector.rs"
"Injector not found. Turn off your antivirus and restart Potassium."
"Injection failed (exit code N)."
"RobloxPlayerBeta.exe"
"Potassium.exe"
"AttachError"  "kind"  "channel"  "Mismatch"  "pid"  "installDir"  "message"
"could not close the Roblox client:"
```

Interpretation:
- `src\injector.rs` is a single Rust source file compiled into the launcher — it orchestrates (the launcher does the pre-flight: pid detection, install-dir resolution, Roblox close).
- `AttachError` is a serde-tagged enum with discriminants `channel | Mismatch | pid | installDir | message` — the IPC AttachError variant surface.
- The launcher spawns `Potassium.exe` (sibling path `bin\Potassium.exe`) via `CreateProcessW` — byte-cited at IAT offset `0x1a2a912` in the launcher. Exit code read via `GetExitCodeProcess` (adjacent IAT symbol).
- `"Injector not found"` = `CreateProcessW` failed with ERROR_FILE_NOT_FOUND / ERROR_PATH_NOT_FOUND → the inner exe is missing from disk (Defender ate it).
- `"Injection failed (exit code N)"` = inner exe ran but returned non-zero.
- `"No Roblox client found"` = pre-spawn PID scan returned empty.

## 5. Inner `bin\Potassium.exe` IS the manual mapper

The file `C:\Users\dasti\AppData\Local\Temp\potassium-mapping-xor.txt` (my own earlier RE output, 1296 bytes, dated 2026-11-29 20:50) catalogs the XOR-0xC4 obfuscated API name table from the inner exe:

```
NtMapViewOfSection       8A B0 89 A5 B4 92 AD A1 B3 8B A2 97 A1 A7 B0 AD AB AA
ZwMapViewOfSection       9E B3 89 A5 B4 92 AD A1 B3 8B A2 97 A1 A7 B0 AD AB AA
MapViewOfFile            89 A5 B4 92 AD A1 B3 8B A2 82 AD A8 A1
MapViewOfFileEx          89 A5 B4 92 AD A1 B3 8B A2 82 AD A8 A1 81 BC
CreateFileMappingA       87 B6 A1 A5 B0 A1 82 AD A8 A1 89 A5 B4 B4 AD AA A3 85
CreateFileMappingW       87 B6 A1 A5 B0 A1 82 AD A8 A1 89 A5 B4 B4 AD AA A3 93
NtCreateSection          8A B0 87 B6 A1 A5 B0 A1 97 A1 A7 B0 AD AB AA
ZwCreateSection          9E B3 87 B6 A1 A5 B0 A1 97 A1 A7 B0 AD AB AA
VirtualAlloc             92 AD B6 B0 B1 A5 A8 85 A8 A8 AB A7
VirtualAllocEx           92 AD B6 B0 B1 A5 A8 85 A8 A8 AB A7 81 BC
VirtualProtect           92 AD B6 B0 B1 A5 A8 94 B6 AB B0 A1 A7 B0
VirtualQuery             92 AD B6 B0 B1 A5 A8 95 B1 A1 B6 BD
NtAllocateVirtualMemory  8A B0 85 A8 A8 AB A7 A5 B0 A1 92 AD B6 B0 B1 A5 A8 89 A1 A9 AB B6 BD
NtWriteVirtualMemory     8A B0 93 B6 AD B0 A1 92 AD B6 B0 B1 A5 A8 89 A1 A9 AB B6 BD
NtProtectVirtualMemory   8A B0 94 B6 AB B0 A1 A7 B0 92 AD B6 B0 B1 A5 A8 89 A1 A9 AB B6 BD
```

This is **the full manual-map primitive set** — `NtAllocateVirtualMemory + NtWriteVirtualMemory + NtProtectVirtualMemory + NtMapViewOfSection + VirtualAllocEx` — present as XOR-C4 obfuscated names in the inner exe. The inner `bin\Potassium.exe` IS the manual mapper that writes `Potassium.dll` into RobloxPlayerBeta.exe's address space. F174's claim that `Potassium.dll` has no manual-mapper was correct — the mapper lives in the sibling inner exe, not the DLL being mapped.

## 6. Scheduled tasks — none

`Get-ScheduledTask | Where TaskName -like *otassium*` returned zero rows. No auto-run entry, no update task.

## 7. Backend endpoints visible in launcher

Extracted from launcher string scan:

| Endpoint | Purpose |
|---|---|
| `https://files.potassium.pro/version` | Latest version check (per F175) |
| `https://files.potassium.pro/hashes` | SHA integrity list for `Potassium.dll`, `Potassium.exe`, `Decompiler.exe` |
| `https://files.potassium.pro/<file>` | File fetch for updates |
| `https://api.potassium.pro/login` | Auth → HS256 JWT → `bin\user.bin` (per F176) |
| `https://telemetry.potassium.pro/v1/re-events` | **"re-events" telemetry channel** — launcher phones home on reverse-engineering events (new) |

`re-events` endpoint is the first byte-cited evidence of RE-detection telemetry. Does not say WHAT it reports (needs decomp of the caller — out of scope for F232).

## 8. Tauri IPC vocabulary (launcher-side, byte-cited)

- `__CHANNEL__:` — Tauri `Channel` IPC token for async progress streams
- `tauri-2.11.2\src\ipc\mod.rs` — source path confirms Tauri 2.11.2 (matches F175)
- `__TAURI_SCRIPT_NONCE__`, `__TAURI_STYLE_NONCE__` — CSP nonce substitution
- `__TAURI_INVOKE_KEY__` — Tauri invoke-handler ACL token
- `plugin ... not found`, `Command ... not found`, `Command ... not allowed by ACL` — plugin/command rejection paths
- `src\webview\mod.rs` (`tauri-2.11.2`) — Tauri webview module
- `rmcp: 118 hits`, `mcp_: 7 hits` — confirms F175 rmcp 2.2.0 MCP server
- `127.0.0.1:` ×6, `localhost:` ×2 — localhost bind sites for MCP / ipc server

## 9. Confusion from parent-context names

Files `C:\Users\dasti\AppData\Local\Temp\corvus_inject.{out,err}` and `C:\Users\dasti\AppData\Local\Temp\inject_hijack_stdout.txt` are **my own CorvusExec tooling output**, not Potassium. `corvus_inject.out` shows my `[hollow]` injector logs targeting `dxgi.dll::DXGIReportAdapterConfiguration` in a different target (pid 6336). Discounted.

## 10. Phase C implication

For CorvusExec Potassium-copy pivot:

- **Mapper lives in a separate exe, not the DLL.** This is a cleaner architectural separation than our current `loader/` + `runtime/` split: loader HAS the manual-map primitives, runtime DLL has none. Already matches our design — no change needed.
- **Defender signature `Trojan:Win64/Zusy.CH!MTB` fires on the mapper exe at rest.** This is AV detection of the manual-map primitive set (XOR-C4'd names + `NtMapViewOfSection` + `NtWriteVirtualMemory` combo). YARA rule inference: look for ≥3 of the XOR-C4 patterns above in a single .text region. Our loader likely triggers the same rule — worth running VirusTotal on `loader.exe` to confirm, but not this fork's scope.
- **"Injector not found" is UX failure, not evasion failure.** Potassium relies on user disabling AV once; after the inner exe is restored from quarantine + folder-excluded, future runs succeed.
- **Telemetry endpoint `/v1/re-events`** suggests Potassium reports RE-tool presence back to server. Our Phase C clone should NOT phone home — adds attack surface and links identity. Skip.

## 11. Followups out of scope for F232

- Decompile `telemetry.potassium.pro/v1/re-events` sender — what does it actually report?
- Byte-walk the `CreateProcessW` call site in launcher to find exact command-line args passed to inner exe (pid? port? install path?)
- `bin\Potassium.exe` 14.5MB is quarantined; owner would need to restore from Defender quarantine + exclude folder before we can RE it directly (new fork scope)
- Establish inter-exe IPC channel bytes (launcher ↔ inner exe) — likely stdin/stdout + exit code, needs decomp walk
