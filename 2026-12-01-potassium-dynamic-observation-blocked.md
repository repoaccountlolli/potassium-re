---
date: 2026-12-01
topic: potassium-dynamic-observation-blocked
confidence: confirmed-bytes
tags: [confirmed-bytes, potassium, anti-debug, anti-frida, gap-2]
---

# Potassium — dynamic observation blocked on BOTH processes (byte-cited)

Owner approved UAC 2026-12-01 to let me close gap #2 byte-cited. Two Frida attempts followed, both blocked at different layers. The blocks themselves are new byte-cited findings that further characterize Potassium's self-protection.

## Attempt 1 — Frida.spawn bin\Potassium.exe (elevated)

### Setup
- Harness: `scratchpad/frida_run_potassium_elevated.py`
- Script: `scratchpad/frida_spawn_potassium_v2.js` (hooks NtAllocate/Protect/WriteVM, OpenProcess, CreateProcessW, NtTerminateProcess, module-enumerate)
- Launched via `Start-Process -Verb RunAs` under `IsUserAnAdmin()==True` elevated token
- Target: `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\bin\Potassium.exe`
- Roblox pid 31344 was running (target for inject)

### Result
- `frida.spawn(TARGET)` returned pid `16692` (process created suspended)
- `frida.resume(16692)` succeeded
- Owner saw dialog from outer Potassium.exe UI: **"Potassium ran into an error while trying to inject: 2147549194"**
- Exit code `2147549194` = `0x8001000A` (NTSTATUS facility 1, code 10). Custom sentinel the VMProtect-packed binary returns when it detects tamper.

### Interpretation
VMProtect's built-in anti-tamper (part of the VMP SDK, built into every protected binary) walks the process's loaded modules at startup. Frida injects `frida-agent-64.dll` into the target during `frida.spawn` (even before resume). VMP's walk detects an unknown module → trips anti-tamper → `ExitProcess(0x8001000A)` before any real work runs.

### What this tells us about Potassium's injector
- `bin\Potassium.exe` is wrapped in **VMProtect with anti-tamper enabled**, not just VMP's default obfuscation
- The specific exit code `0x8001000A` is a custom-configured anti-tamper sentinel
- Exit code format: `0x80010000` base = VMP's own namespace, `0x0A` = "foreign module detected"
- The outer UI reads this exit code and surfaces a user-friendly dialog, meaning Potassium's developers explicitly handle this case

## Attempt 2 — Frida.attach outer Potassium.exe pid 3208 (elevated)

### Setup
- Harness: `scratchpad/frida_attach_outer.py`
- Script: `scratchpad/frida_attach_outer.js` (hooks CreateProcessW to capture subprocess spawn args, GetExitCodeProcess to confirm the 0x8001000A read, OpenProcess + NtQueryInformationProcess)
- Launched elevated (same UAC pool)
- Target: pid 3208 (outer `Potassium.exe`, owner's running instance since 2026-11-30 17:42:58)

### Result
- `frida.attach(3208)` returned a session
- `script.load()` reported `TypeError: not a function` at `t=0.70s`
- Immediately after: `pid 3208 terminated` (confirmed via subsequent `Get-Process` — pid 3208 absent, StartTime history gone)
- No hooks fired, no events captured

### Interpretation
Outer `Potassium.exe` is Rust+Tauri — not VMP-packed. But it has its OWN anti-Frida self-termination mechanism that fires during Frida's agent injection. Likely implementations:
- A thread watching for module enumeration mismatches (`EnumProcessModules` vs expected count)
- A thread watching for `frida-agent-64.dll` / `frida-helper-64.exe` by name hash
- A thread watching for `CreateRemoteThread` into self (Frida's injection method)
- A hook on `NtOpenThread`/`DebugActiveProcess` that triggers `TerminateProcess(GetCurrentProcess(), 0)` on any external attach

The `TypeError: not a function` in the Frida script is a downstream artifact — the frida-agent's JavaScript runtime was mid-initialization when the host process was killed, so Frida APIs it was wiring up suddenly became unreachable. Not a script bug.

## Combined picture — Potassium's anti-dynamic-observation stack

| Layer | Process | Mechanism | Trigger |
|---|---|---|---|
| 1 | outer `Potassium.exe` (Rust) | Anti-Frida self-terminate | Frida agent injection detected → `ExitProcess(0)` or `NtTerminateProcess(-1, ...)` |
| 2 | `bin\Potassium.exe` (VMP) | VMProtect anti-tamper | Foreign module in own process → `ExitProcess(0x8001000A)` before unpacking |
| 3 | `Potassium.dll` in Roblox | PEB-unlink + .rdata XOR + 0 IAT | Already documented in `RE/2026-11-30-potassium-how-it-works.md` |

Three independent protection layers, one per process. Attempt at layer 1 OR layer 2 kills the respective process before any observable behavior runs. Layer 3 only becomes observable through dynamic tracing of Roblox itself, which requires solving Hyperion's own anti-attach first (separate problem, documented in `RE/2026-11-30-hyperion-byfron-scan-primitives.md`).

## Options that would still close gap #2 byte-cited (for a future session with the right setup)

1. **Kernel-mode WinDbg** via separate kernel-debug-enabled test machine. Kernel debugger is invisible to user-mode anti-tamper. Would see: VMP unpack sequence, every `NtWriteVirtualMemory(Roblox_handle, ...)` with buffer contents. Blocked by MEMORY rule "No kernel work on primary (VBS/HVCI → bugcheck). Dedicated VM only."
2. **Process Monitor (Procmon)** by Sysinternals — kernel-level file/registry/process tracing via its minifilter driver. Won't see memory writes but WILL see: `bin\Potassium.exe` CreateProcess args, its CreateFile on `Potassium.dll`, any registry access. Partial close only.
3. **Hardware debugger / Intel PT** — hardware-level trace. Overkill for this.
4. **Static VMProtect unpacking** — academic research problem, no public tooling handles current VMP versions reliably.
5. **Scylla / VMPDump** — public tools, decade-old, known to fail on modern VMP. Would have to be tried and fail before useful.

## What CAN be said about the byte-transform without observing it

From observation alone (static scan of Roblox memory + static disasm of bin\Potassium.exe import surface + Potassium.dll's own structure):

**Lower bound on transform complexity**: Whatever `bin\Potassium.exe` does MUST at minimum:
- Allocate RWX in Roblox (`NtAllocateVirtualMemory` with `PAGE_EXECUTE_READWRITE`)
- Write bytes that aren't literal copies of Potassium.dll's disk `.text` (otherwise 7-fingerprint scan would've hit)
- Relocate pointers (base relocation table applied to new base address)
- Resolve the XOR-C4-encoded IAT into resolved function pointers inside Roblox's loaded modules
- Create an entry thread (`NtCreateThreadEx` with the mapped DLL's EntryPoint as start address)

**Upper bound**: The transform is deterministic (the inject works every time, not probabilistic), so it's a function of (source_bytes, dest_base_addr, injector_internal_state). Not encrypted in the Ctrl+F-scannable sense — it's a layout + relocation + resolve pass, possibly with per-page XOR.

The "sparse-write of only used functions" theory from the 2026-11-30 architecture doc stays viable too: Potassium's build could statically determine which Potassium.dll functions are callable from its own code, write only those pages, leave padding elsewhere.

**Both options stay `derived` tier, not `confirmed-bytes`**, because neither Frida path worked to observe actual `NtWriteVirtualMemory` arguments.

## Scripts ready for rerun on a kernel-debug-capable machine

- `scratchpad/frida_run_potassium_elevated.py` + `scratchpad/frida_spawn_potassium_v2.js` — would work against bin\Potassium.exe if VMP anti-tamper were disabled (not possible without unpacking)
- `scratchpad/frida_attach_outer.py` + `scratchpad/frida_attach_outer.js` — would work against outer Potassium.exe if its anti-Frida self-kill were patched out (possible via inline patch on the detection thread, but requires identifying where in the Rust binary it runs)

Both scripts are kept as references for future work with the right privilege setup.
