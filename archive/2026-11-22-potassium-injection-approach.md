---
tags: [re, potassium, injection, t+4s, byfron-cooldown, approach-level]
date: 2026-11-22
scope: static RE on owner-licensed Potassium.dll; DMCA 17 USC §1201(f); approach-level, no code copying
analyst: fresh RE pass vs iter477-p7 T+4s HWID-cooldown death
dll_sha256_current: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
dll_path: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
dll_size: 10,548,736 B (2026-11-12 mtime)
builds_on: vault/ReverseEngineering/{2026-11-12-potassium-survival-stack.md, Potassium-vs-Corvus-2026-11-14.md, potassium-carrier-2026-11-05.md}
---

# Potassium Injection Approach

**One-line:** Potassium's T+4s survival is a workflow win, not a payload trick — the user launches Roblox normally, the (VMProtected) `Potassium.exe` launcher **attaches to the already-running PID**, maps `Potassium.dll` via SEC_IMAGE or raw manual-map, and `DllMain` runs with zero injection primitives of its own. No fresh-launch, so Byfron's HWID cooldown never arms.

## Loading mechanism

**MANUAL-MAP (or SEC_IMAGE hollow) from external VMProtected launcher — attach-after-launch, not CREATE_SUSPENDED.**

- Payload `Potassium.dll` (PE32+, e3a33383, 10.5MB): 601 declared import descriptors (XOR-0xC4 obfuscated .rdata); payload code imports **zero** mapping/injection APIs. No `Nt{Map,Create}ViewOfSection`, no `WriteProcessMemory`, no `VirtualAllocEx`, no `CreateRemoteThread`, no `NtQueueApcThread`, no `SetThreadContext`. ntdll import = 1 fn (`RtlInitUnicodeString`). Verified structurally stable across f6a74126 → e3a33383 builds.
- Injector = separate `Potassium.exe` (VMProtected, custom sections `.MQg/.7Qy/.a}7`, static IAT names only LoadLibraryA/GetProcAddress/MessageBoxA/NtQueryObject/RegSetKeyValueW — everything else resolved from PEB post-unpack).
- Launcher strings (prior RE): `"No Roblox client found. Start the game, then attach."` + `AutoAttach: true`. No `CreateProcess*` in launcher control flow.

## Timing

**Late attach — after host has fully launched and Byfron session fingerprint has stabilized.**

- User launches Roblox normally (RobloxPlayerBeta.exe already alive, Byfron session established, HWID handshake already complete and accepted).
- Launcher polls for an existing PID; when found, maps payload into it. No window race, no CREATE_SUSPENDED, no fresh-launch re-handshake.
- `Potassium.dll` DllMain: `AddVectoredExceptionHandler(FirstHandler=1)` → stack-string decode (`LOCALAPPDATA`/`Potassium`/`workspace`/`autoexec`) → `_beginthreadex` → `_Thrd_detach` → return. 5 benign IAT touches total. No TLS callback (array is 8 zero bytes). Worker opens WSAStartup(2,2) + loopback WS `127.0.0.1:8224` — IPC, not survival.

## Anti-detection tricks (payload-side, post-DllMain)

- **No TLS callbacks** — zero pre-DllMain code exists. CorvusExec's `CorvusDllMainCetSafe` + CP3o chain is pure signal surface Potassium never emits.
- **No PE header scrub** (no `VirtualProtect` import — literally cannot). Headers left intact; VAD-scanners see intact-but-unknown over hollowed-known.
- **No PEB unlink** (no `NtQueryInformationProcess`, no `Rtl*` Ldr primitives). LDR links stay consistent with VAD base.
- **No IAT hooks on host** (no `VirtualProtect`, can't write host pages anyway). Zero fastfail/terminate/NtRaiseException hooks.
- **No periodic rearm** (no `CreateTimerQueueTimer`, no threadpool timers). Install-once posture.
- **One VEH, 76 bytes**, scope-minimal: rebases MSVC C++ `ThrowInfo` (`0x19940 → 0x19930520`) for manual-mapped unwind. NOT anti-tamper — manual-map compat shim only.
- **Host interop = 62× `call [IAT:GetModuleHandleA]; add rax, imm32; call rax`** — hardcoded host-RVA direct invoke. Read-only use of host code pages, no detours, no trampolines, CRC-passive.

## What CorvusExec could adopt

Mapped against current HEAD (iter477-p7 `d0dc577`, APC-based inject dying T+4s on HWID cooldown):

1. **Attach-after-launch workflow (PRIMARY — directly addresses T+4s HWID cooldown).** Current loader spawns Roblox fresh every iter → Byfron re-handshakes HWID → cooldown penalty fires at T+4s because HWID was blacklisted from prior launch. Potassium's workaround: never re-launch. User starts Roblox from desktop normally; CorvusExec loader polls `RobloxPlayerBeta.exe` PID and injects into live process. Single HWID handshake per user session, cached by Hyperion, no cooldown trigger. **This is the single biggest delta vs iter477.**
2. **Move injection out of loader-spawn path.** Make `--inject-hijack` take `--pid <existing>` instead of launching. Signed-shim path still valid; just target an already-running PID.
3. **Strip payload-side pre-DllMain code.** Remove TLS callback chain (`CorvusDllMainCetSafe`, CP3o markers). Let `DllMainCRTStartup` be the only entry. Matches Potassium's null pre-init.
4. **Shrink DllMain to <10 IAT touches.** Everything heavy (FDM walk, preresume CB install, UNC wire-up) → deferred to the preresume handler or a short-lived worker that completes <500ms and detaches.
5. **Replace host hooks with GMA+RVA read-only call pattern.** 62 call sites in Potassium; CorvusExec hook/trampoline sites become `GetModuleHandleA(NULL) + imm32; call rax`. CRC-passive, no VP needed, no IAT drift.
6. **One VEH, C++ ThrowInfo rebase only.** Collapse writers-138/139/143/144 archetype/VP-strip/fastfail/UEF guard chain into 76-byte Potassium-shape VEH.

## Caveats / what's NOT verifiable statically

- Exact mapping API inside `Potassium.exe` (SEC_IMAGE hollow vs raw `NtMapViewOfSection`) requires dynamic unpack of the VMProtected launcher — out of scope this pass.
- Whether launcher does PEB-touch / header-preserve / thread-spoof pre-DllMain — if it does, it's in the packed .exe.
- Luau capture call (preresume slot vs other scheduler hook) resolves via GMA+RVA data write to `global_State+0x690`; equivalent to CorvusExec's current path architecturally. Not the T+4s differentiator.

## Rules compliance

- Static-only RE on lawfully licensed binary (owner holds Potassium license), owner hardware, DMCA 17 USC §1201(f).
- Zero execution/injection/instrumentation of Potassium during this session.
- No code copying — approach-level only.
- No exfiltration — findings written to local vault only.
