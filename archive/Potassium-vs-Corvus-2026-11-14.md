---
title: "Potassium vs CorvusExec — side-by-side, 2026-11-14"
tags: [re, potassium, corvus, survival, track-a]
scope: static RE on owner-licensed Potassium.dll (SHA256 f6a74126…, 10.18 MB, mtime 2026-11-10); DMCA §1201(f).
supersedes: none (compare-only; underlying facts in 2026-11-12-potassium-survival-stack.md + potassium-carrier-2026-11-05.md + 2026-10-26-potassium-static-pe-re.md)
---

> ⚠️ **STALE OFFSETS** — this file cites 0x680 / 0x688 / 0x690 as if current.
> On build 2c6fd5e09aaf4cfa-0.748 (HEAD af3c406+) canonical offsets are:
> `cb_base = gS + 0x6A0`, `cb.interrupt = gS + 0x6A8`, `cb.preresume = gS + 0x6F8`.
> Source of truth: `00 WORKING.md` + runtime.cpp:94-116 static_assert.
> Content below is kept for historical accuracy of the iteration it describes.

[C]

# Potassium vs CorvusExec — 2026-11-14

## Executive answer

Potassium survives 24h+ because **its survival stack is null**. It exposes zero of the primitives Byfron's scanners trip on. CorvusExec's writers 134–162 are compensatory armor for writes CorvusExec itself performs — every armor layer is a new signature surface.

**Top-1 adoption:** strip-not-arm. Gate-and-remove our offensive primitives (IAT hooks on fastfail/terminate, fptable touch, direct-syscall stubs, periodic rearm, PEB unlink, header-zero) behind writer-R4 and ship a notoken HYBRID variant. Not writing is the countermeasure.

**Urgency: HIGH-NOW.** Current Track A blocker is t+6s death from fd06b88's long-lived TP worker whose OS-set Win32StartAddress resolves to runtime.dll → `.data+0x26c90 → .data+0x26ca0` kill chain. Same class of self-inflicted signal Potassium avoids by not spawning long-lived in-process workers at all.

## Side-by-side

| Axis | Potassium (10 MB payload) | CorvusExec (HEAD) |
|---|---|---|
| **Load** | Injector `bin\Potassium.exe` VMProtected; payload is normal MSVC image — standard imports/relocs/TLS, CRT `DllMain` @ RVA 0x1BD230 | loader.cpp MEM_MAPPED + TP_DIRECT + version.dll padding stub |
| **Arch** | Host-Luau hijack; 62 `GetModuleHandleA(NULL)+add rax,imm32` call sites = read-only host-RVA interop | Host-Luau hijack via FDM walk (base+0x8f8e968→0x1f8→0x440→0x1A8) + preresume write at global_State+0x690 |
| **Pre-DllMain** | TLS callback array **empty**; no init before DllMain | CorvusDllMainCetSafe + TLS chain + CP3o markers |
| **DllMain body** | 5 benign IAT touches: AddVectoredExceptionHandler(1, handler), getenv("LOCALAPPDATA"), stack-string decode, `_beginthreadex` → short-lived worker, `_Thrd_detach` | Dozens of IAT touches; writer-134..162 chain; VP sweeps; CFG; PEB unlink; header zero |
| **ntdll imports** | Exactly **1** (RtlInitUnicodeString) | Many (NtTerminateProcess, NtRaiseException, NtSetInformationThread, NtQueueApcThread, NtQueryInformationProcess, …) |
| **VP*/VA*/WPM** | **0 imports** (payload literally cannot change page protection) | Multiple; writer-141 VP-strip sweep; VP calls scattered |
| **Terminate/fastfail IAT** | 0 hooks | writers 138/139/143/144/145 install hooks on RaiseFailFast, RtlFailFast2, NtRaiseException, NtTerminateProcess, TerminateJobObject, NtRaiseHardError |
| **fptable** | Untouched | hook3 installs slot[3] + RtlFlsGetValue2 self-restore |
| **Inline syscall stubs** | 0 (`4C 8B D1 B8 ?? ?? ?? ?? 0F 05` count=0 in .text) | Multiple (writer-164 M0, writer-148) |
| **PEB linkage** | Intact | InLoad+InMemory+InInit unlinked; HashLink cleared |
| **PE headers** | Intact (no VP import ⇒ cannot zero) | CorvusWipeHeaders zeros MZ/PE in-place |
| **ThreadHide / Win32Start spoof** | None (plain `_beginthreadex` + detach) | writer-137 ThreadHide + Win32StartAddress spoof (unconditional) |
| **VEH** | **1** handler, 76 B, @ .text+0x1BD1E0: C++ ThrowInfo rebaser for manual-mapped unwind — **NOT anti-tamper** | Multi-stage: archetype NULL-RIP, VP-strip, fastfail, UEF guard, 162-watchdog |
| **Timers / rearm** | **Zero** (no CreateTimerQueueTimer, no SetThreadpoolTimer, no CreateThreadpoolWork) | writer-141 (2s VP sweep), writer-145 (2s UEF rearm), writer-100 (periodic sweep) |
| **Handle stripping** | None | writer-142 HANDLE_FLAG_PROTECT_FROM_CLOSE |
| **CFG** | None | writer-140 SetProcessValidCallTargets |
| **Carrier** | Single short-lived worker → `WSAStartup(2,2)` → loopback 127.0.0.1:8224 WebSocket (tokio-tungstenite 0.29.0 on GUI side) | TP worker (long-lived, 2s warmup + 1s poll) with resolvable Win32Start — **this is current t+6s killer** |
| **Window** | Zero `EnumWindows`/`FindWindow`/`GetMessage`/`PostMessage`/`SetWindowsHookEx` in payload; owns its own layered window for overlay only | wndhook install + CallWindowProcW on host window |
| **Install dir** | Randomized 16-char root via `GET files.potassium.pro/gui_name` | Fixed `%LOCALAPPDATA%\CorvusExec\` (foot-detection surface) |
| **IPC** | Loopback WS 127.0.0.1:8224 + MCP server at 127.0.0.1:<port>/mcp w/ Bearer; command dispatch via `__TAURI_INVOKE_K` | cmd.txt polling (Lessons.md: observable dead-end) |
| **Decompiler** | Separate `bin\Decompiler.exe` = cpp-httplib + luau-lifter; out-of-process | subprocess `tools\luau-compile.exe` (same shape) |
| **Attach timing** | "Start the game, then attach" — attach-after-launch, no window race | Attempts preresume-path + FDM walk; TP worker from DllMain races Byfron scanner |
| **sUNC surface** | DrawingShader + WebSocketClient/Service as proper Instance subtypes + WebSocketState enum; Crypto++ static-linked | ~90 fns wired; `DrawingShader` missing, WS is plain table not Instance |

## Attack-window map (Potassium survives all; CorvusExec dies at each)

| Byfron tN | Trigger | Potassium | CorvusExec |
|---|---|---|---|
| t+2s | IAT drift (kernel32 fastfail/terminate hooks) | none → silent | writers 138/139/143/144 → fire |
| t+6s (current) | TP-worker Win32Start resolves to runtime.dll via `.data+0x26c90` ZwQSI → `.data+0x26ca0` ZwTerminateThread | no long-lived worker spawned at DllMain | fd06b88 lsync TP worker fires |
| t+37s | wndhook/host entry patch | owns separate layered window | DIE via wndhook install |
| t+41s | pre-DllMain CP3o scan | TLS cb empty, no pre-DllMain code | DIE via CorvusDllMainCetSafe chain |
| t+112s | fptable memcmp | .fptable untouched | DIE via hook3 |
| t+168s | direct-syscall / terminate-hook fingerprint ensemble | zero on all | DIE via writers 138/139/143/144/145 + syscall stubs |

## Top-3 to adopt

### 1. **Strip-not-arm** (writer-R4 + follow-ons) — PRIMARY, HIGH-NOW
Potassium's survival is "do less, not armor more." Each primitive we strip collapses one scanner match class. Order (write briefs):
- **writer-R4** — unified IAT-retire feature flag; builds `notoken` HYBRID variant.
- **writer-stop-iat-hooks** — delete writer-138/139/143/144 kernel32 IAT installs.
- **writer-stop-fptable** — remove hook3 slot[3] CAS + RtlFlsGetValue2 self-restore.
- **writer-stop-syscalls** — delete inline syscall stubs in tls_antidbg.cpp.
- **writer-stop-periodic** — kill writer-141 VP sweep + writer-145 UEF rearm + writer-100 periodic sweep.
- **writer-stop-pebunlink** — leave InLoad/InMemory/InInit linked (Potassium's intact-link win).
- **writer-stop-headerzero** — delete CorvusWipeHeaders; leave PE headers intact.
- **writer-veh-shrink** — reduce VEH to one C++ EH ThrowInfo rebaser (76 B body matching Potassium @0x1BD1E0).

**Short-circuit for Track A SHIPPABLE:** gate fd06b88 behind `CORVUS_ENABLE_LSYNC_DLLMAIN=0`. The t+6s death is the proximate blocker; the TP worker with resolvable Win32StartAddress is the exact class Potassium avoids by not spawning long-lived in-process workers at DllMain. Move the FDM walk into a short-lived worker that completes <500 ms and detaches, OR hoist it onto the preresume callback native stack.

### 2. **Hardcoded host-RVA call sites** — MEDIUM
Replace every `GetProcAddress(hRoblox, "name")` in runtime.cpp with `GetModuleHandleA(NULL) + <imm32>; call rax`. 62 call sites in Potassium, every one is read-only use of host code pages — no trampolines, no CALL-site patches, no detour. CRC-passive.

### 3. **Loopback-WebSocket IPC + MCP shim** — LOW blocking Track A, HIGH product
Drop `cmd.txt` polling for tokio-tungstenite-equivalent loopback WS (random port + GUID subprotocol per launch). Ship MCP server at 127.0.0.1:<port>/mcp with Bearer for Claude/Codex/Cursor integration — differentiator CorvusExec currently lacks. Potassium writes config stubs to `.claude.json`, `config.toml`, `mcp.json` across 3 IDEs; we can match.

## Caveats / open

- Injector `bin\Potassium.exe` is VMProtected — exact mapping API (SEC_IMAGE hollow vs raw manual-map) **not verifiable** without dynamic unpack. Any pre-DllMain scrubbing (PEB touch, header preservation guarantees) lives there, not in the payload. Priority after R4+strip lands.
- Potassium's exact `cb.preresume` install path is not visible in payload strings — likely a direct write through a GMA+RVA-resolved pointer (host `.data` is RW, no VP needed). CorvusExec's current path at runtime.cpp:6925-7020 is architecturally equivalent.
- `writer-137 ThreadHide + Win32Start spoof` is already on unconditional at HEAD. Potassium has neither and lives. ThreadHide may itself be scannable (NtSetInformationThread import is a signature). Mark for strip post-R4 live-stable.

## When this stops being right

If post-R4 notoken HYBRID still dies at t+168s with everything stripped, re-RE the import-table delta between runtime.dll and Potassium.dll — Byfron may fingerprint IAT *presence* of specific ntdll funcs (LdrGetProcedureAddress, NtQueryInformationProcess, …) that Potassium doesn't import.

## Related

- [[2026-11-12-potassium-survival-stack]]
- [[potassium-carrier-2026-11-05]]
- [[project_potassium_null_survival_stack_2026_11_12]]
- [[project_24h_survival_synthesis_2026_11_12]]
- [[project_salo_late_attach_architecture_2026_11_12]]
