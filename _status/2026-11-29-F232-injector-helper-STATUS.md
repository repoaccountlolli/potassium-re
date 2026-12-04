---
fork: F232
status: DONE
date: 2026-11-29
---

F232 complete. Deliverable at `2026-11-29-F232-injector-helper.md`.

**Verdict**: No separate injector helper .exe exists. The missing "Injector" IS `bin\Potassium.exe` (14.5MB inner exe, F172), which Windows Defender quarantines as **`Trojan:Win64/Zusy.CH!MTB`** (ThreatID `2147971298`, 11 hits). Launcher `src\injector.rs` orchestrates `CreateProcessW` on it; failure prints "Injector not found. Turn off your antivirus and restart Potassium."

Byte-cited: install tree (zero .exe), SHA256 `F598BB94...` for both launcher copies (install + `%TEMP%\Potassium_launcher.exe`), Defender ThreatID `2147971298 = Trojan:Win64/Zusy.CH!MTB`, launcher IAT has `CreateProcessW + GetExitCodeProcess` but NO manual-map primitives (per F175), inner exe HOLDS the XOR-0xC4 obfuscated manual-map name table (`NtAllocateVirtualMemory + NtWriteVirtualMemory + NtProtectVirtualMemory + NtMapViewOfSection + VirtualAllocEx`).

Bonus finds for later forks:
- New backend endpoint `https://telemetry.potassium.pro/v1/re-events` — Potassium phones home on RE events.
- Tauri 2.11.2 confirmed via `src\ipc\mod.rs` string. rmcp 118 hits. MCP server binds 127.0.0.1 (6 hits).
- Potassium has per-file SHA integrity list fetched from `files.potassium.pro/hashes` covering `Potassium.dll`, `Potassium.exe`, `Decompiler.exe`.
- %LOCALAPPDATA%\Potassium is user data dir (symlinked via .lnk from install root). Contains `autoexec/`, `scripts/`, `workspace/`, `settings.json`.
- Zero scheduled tasks.
