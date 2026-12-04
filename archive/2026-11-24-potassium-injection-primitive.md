---
date: 2026-11-24
kind: injection-primitive-byte-audit
target: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
size: 10548736 bytes
scope: identify Potassium's injection primitive from byte evidence; evaluate 6 candidates
method: static byte reading of on-disk payload DLL + folder enumeration; no execution
dmca: 17 USC § 1201(f) interop research on owner-licensed binary
confidence: HIGH on what DLL does NOT do; UNKNOWN on what injector does (not on disk)
---

# Potassium — injection primitive byte audit

## 0. DONE line

`DONE primitive=unknown` — injector binary not present on disk; payload DLL alone proves only exclusion.

## 1. What IS on disk

```
OpXOyuApWKTlFzrV/
├── autoexec.lnk, scripts.lnk, workspace.lnk  → %LOCALAPPDATA%\Potassium\{autoexec,scripts,workspace}
├── msvcp140.dll, vcruntime140.dll, vcruntime140_1.dll  (MSVC CRT)
├── WebView2Loader.dll  (159 816 B, MS Edge WebView2 loader)
├── Potassium.exe.WebView2/  (WebView2 per-exe cache dir — proves Potassium.exe DID run here, but is now gone)
├── scripts/  (user scripts)
└── bin/
    ├── Potassium.dll   (10 548 736 B — PAYLOAD DLL — this audit)
    ├── Decompiler.exe  (2 788 352 B — separate tool, UNC decompiler)
    ├── data.json, settings.json, tabs.json, user.bin  (config)
```

`Potassium.exe` (the actual injector) is **absent**. The cache dir `Potassium.exe.WebView2/` proves it ran from this folder previously; file enumeration of `C:\Users\dasti\{Downloads,AppData\Local,AppData\Roaming,Program Files,Program Files (x86)}` finds no other `Potassium.exe` binary on this machine.

Prior byte-RE (`CorvusExecVault/ReverseEngineering/potassium-carrier-2026-11-05.md`) on the earlier 10 174 976-byte build (SHA256 9EBBC241…A966BA) states: *"the injector is elsewhere; launcher spawns packed `bin\Potassium.exe <pid>`; that binary's `.text/.rdata` have RawSize=0 and code lives in custom sections `.MQg`/`.a}7`"*.

Current build (10 548 736 B, 2026-11-24) matches the same payload posture (XOR-0xC4 `.rdata`, same CRT, same import layout) — audit below.

## 2. Byte scans on current Potassium.dll

### 2.1 PE layout
- PE32+, 6 sections: `.text` raw [0x400 .. 0x3EA200), `.rdata` raw [0x3EA200 .. 0x4DCA00), `.data`, `.pdata`, `.rsrc`, `.reloc`.
- `inspect_pe_imports`: 817 descriptors, all with empty DLL names and zero functions → canonical Enigma-style static IAT scramble. **Plaintext import names recovered only after single-byte XOR 0xC4 decode of `.rdata`** (prior-RE XOR key verified against this build below).

### 2.2 Plaintext API scan (raw .rdata, no XOR)
- `NtCreateSection`, `NtMapViewOfSection`, `ZwCreateSection`, `ZwMapViewOfSection`: **0 hits**
- `VirtualAllocEx`, `VirtualProtectEx`, `WriteProcessMemory`, `ReadProcessMemory`: **0 hits**
- `CreateRemoteThread`, `NtCreateThreadEx`, `RtlCreateUserThread`, `QueueUserAPC`, `NtQueueApcThread`: **0 hits**
- `LoadLibrary*`, `LdrLoadDll`, `LdrGetProcedureAddress`, `GetProcAddress`, `OpenProcess`: **0 hits** raw

### 2.3 XOR-0xC4 decoded .rdata scan (prior-RE key still valid on this build)
**Imports PRESENT** (binary-level dependency manifest):
| API | raw offset (post-XOR) |
|---|---|
| LoadLibraryA | 0x4D9DCE |
| LoadLibraryW | 0x4DC4A2 |
| LoadLibraryExW | 0x4002E0 |
| GetModuleHandleA | 0x4D9D42 |
| GetProcAddress | 0x4D9DFA |
| RtlInitUnicodeString | 0x4DB940 (**ONLY ntdll import**) |
| DeviceIoControl | 0x4D9F00 |
| VerifyVersionInfoW | 0x4DC58A |
| K32GetModuleInformation | 0x4D9F60 |
| AddVectoredExceptionHandler | 0x4D9ECA |
| WSACreateEvent | 0x405800 |
| WSAEventSelect | 0x4D9C8C |
| WSAWaitForMultipleEvents | 0x4D9C70 |
| RegisterClassExW | 0x4DA192 |
| CreateWindowExW | 0x4DA1CA |
| D3DCompile | 0x4DB900 |
| GetAsyncKeyState | 0x4DA2BE |
| GetMessage | 0x4DA24E |
| strings | IXWebSocket, mbedtls, libcurl, Crypto |

**Imports ABSENT** (byte-verified, 0 hits post-XOR):
- Section API: `NtCreateSection`, `NtMapViewOfSection`, `ZwCreateSection`, `ZwMapViewOfSection`
- Alloc/write/thread API: `VirtualAllocEx`, `VirtualProtectEx`, `WriteProcessMemory`, `ReadProcessMemory`, `CreateRemoteThread`, `NtCreateThreadEx`, `ZwCreateThreadEx`, `RtlCreateUserThread`, `QueueUserAPC`, `NtQueueApcThread`
- Loader API: `LdrLoadDll`, `LdrGetProcedureAddress`
- Process API: `OpenProcess`, `NtOpenProcess`
- Threadpool: `TpWorkCallback`, `CreateThreadpoolWork`, `SubmitThreadpoolWork`
- Window-discovery: `EnumWindows`, `FindWindow`, `GetWindowThreadProcessId`, `PeekMessage`, `PostMessage`
- Carrier DLL names: `windows.ui.xaml`, `CoreUIComponents`, `webview2` (as carrier target string — distinct from `WebView2Loader.dll` which is present as a loader for this module's own WebView2 GUI, not as injection carrier)

### 2.4 Syscall engine scan on .text (raw)
- Canonical direct-syscall stub `4C 8B D1  B8 ?? ?? ?? ??  0F 05` : **0 hits** across ~4 MB `.text`
- Raw `0F 05` (bare syscall opcode) : **8 hits total** → not a direct-syscall engine; likely AV / VEH plumbing
- Raw `68 00 00 00 01` (`push imm32 0x01000000` — SEC_IMAGE as push) : **0 hits** (x64, expected 0)
- `mov r32, 0x01000000` (`B8..BF 00 00 00 01`) : **23 hits** — materializes the value 0x01000000 in a register. 0x01000000 is both `SEC_IMAGE` and a common 16 MB buffer-size constant; disposition unknown from absence of neighbouring Section API imports, so **not conclusive** evidence of SEC_IMAGE use.
- `mov r32, 0x00003000` (`MEM_COMMIT|MEM_RESERVE`) : 31 hits — but with no `VirtualAlloc*` imports to call, these resolve to other uses.

### 2.5 Byte-signature summary
The payload DLL imports **zero** APIs required by any in-process injection primitive. It imports `LoadLibrary*`/`GetProcAddress` for its own CRT/plugin bootstrap (and runtime API resolution), `RtlInitUnicodeString` + `DeviceIoControl` for its Winsock/IPC + anti-debug hygiene, `AddVectoredExceptionHandler` installed in DllMain for error trapping, and the overlay surface (`CreateWindowExW`/`D3DCompile`/`GetAsyncKeyState`/`GetMessage`). Mapping of this module into RobloxPlayerBeta MUST be performed by an external process.

## 3. Per-candidate VERDICT table

| # | Candidate injection primitive | Verdict | Byte evidence |
|---|---|---|---|
| 1 | **SEC_IMAGE full-hollow** (NtCreateSection SEC_IMAGE + NtMapViewOfSection into target) | **NOT SELF** — if used, performed by external injector. 23× `mov r32, 0x01000000` in `.text` is indeterminate without any Section-API import to pair with. | 0 hits on NtCreateSection/NtMapViewOfSection/ZwCreateSection/ZwMapViewOfSection (both raw and XOR-C4). 0 cross-process mapping APIs. |
| 2 | **MEM_PRIVATE manual-map** (VirtualAllocEx + WriteProcessMemory + relocs + resolve imports + CreateRemoteThread/NtCreateThreadEx) | **NOT SELF** — if used, performed by external injector. | 0 hits on VirtualAllocEx/VirtualProtectEx/WriteProcessMemory/ReadProcessMemory/CreateRemoteThread/NtCreateThreadEx/RtlCreateUserThread. Zero direct-syscall stubs (only 8 bare `0F 05`). |
| 3 | **LoadLibrary-attack** (DLL hijack: payload named like a system DLL, dropped next to host, host loads via its own `LoadLibrary*`) | **NEGATIVE** — payload is named `Potassium.dll`, placed in `bin/` beside its own tooling; not in RobloxPlayerBeta's folder; module name is not a known RobloxPlayerBeta dependency. | Folder layout at §1. No carrier-DLL name in .rdata (`windows.ui.xaml`, `CoreUIComponents`, `webview2` → 0 hits post-XOR). |
| 4 | **WebView2 sideload** (CoreWebView2 process hosts payload via a loader DLL) | **NEGATIVE as injection vector into RobloxPlayerBeta** — WebView2Loader.dll + Potassium.exe.WebView2/ cache evidence Potassium.exe's OWN GUI uses WebView2; it is not evidence that Potassium injects INTO RobloxPlayerBeta via WebView2 (Roblox is not a WebView2 host). | WebView2Loader.dll at root belongs to Potassium.exe (GUI), confirmed by matching `.WebView2` cache dir. No `CoreWebView2` / `EBWebView` / `Microsoft.Web.WebView2` strings in Potassium.dll's post-XOR .rdata. |
| 5 | **Signed-shim boot** (payload mapped at RobloxPlayerBeta launch via signed intermediary DLL) | **UNDECIDED from DLL alone** — DLL is normal image with import table + base relocs + CRT DllMain, compatible with either hollowed-signed-image delivery OR with manual-map by a separate injector. No bytes in the DLL itself distinguish the two. | Prior-RE 2026-11-05 §Load path: *"Static analysis of the payload cannot distinguish 'manual map by the injector' from 'hollowed signed DLL'; both end with the image mapped and `DllMain` invoked."* |
| 6 | **Other** (COM hijack / scheduled task / LoadLibrary from injected shellcode / etc.) | **UNDECIDED from DLL alone** — no in-DLL evidence either way. | — |

### 3.1 Prior-RE anchor (same owner's vault, byte-verified on older build 10 174 976 B, SHA256 9EBBC241…A966BA)
`CorvusExecVault/ReverseEngineering/potassium-carrier-2026-11-05.md:46-61`:

> *"Manual map (or signed-image hollowing) performed by the injector, not by the DLL. The payload is compatible with either — it has a resolvable import table and relocs, and expects `DllMain(DLL_PROCESS_ATTACH)` to run. Static analysis of the payload cannot distinguish 'manual map by the injector' from 'hollowed signed DLL'; both end with the image mapped and `DllMain` invoked. The injector itself is packed, so its exact `NtCreateSection`/`NtMapViewOfSection` vs `SEC_IMAGE`-hollow choice is unverified."*

Launcher-side evidence (same note §Load path, Evidence table row 13): *"Start the game, then attach."* and `AutoAttach: true` on the launcher's WebView2 UI → **attach-after-launch** semantics (not boot-race, not TLS-chain). No LoadLibrary-attack either — launcher is user-driven, not SearchDirs-driven.

## 4. Convergent cross-reference with the czwórka synthesis

From `RE/2026-11-24-czworka-convergent-synthesis.md` §1-2, Potassium's post-DllMain behavior inside the host is byte-verified:
- cb-install sites at VA 0x1803423D0 / 0x18034C2DF / 0x18034C3C0 writing to `gS+0x6A8/6B8/6F8`
- Zero host-image writes (no VirtualProtect on RobloxPlayerBeta bytes anywhere)
- Zero host TLS CB nulling / zero host TLS CB install
- Push-driven cb-fire (host calls back)

These are **post-injection** facts. They do not identify the injection primitive, they only confirm the payload's in-process behavior once mapped.

## 5. What would resolve "unknown"

The only path to a byte-level answer is possession of the Potassium.exe injector binary. Options, in order of cost:

1. **Look at owner's live Potassium install** (if present on primary) — the injector should be on disk when the GUI is installed. On THIS machine `AppData\Local\Potassium` is empty and `OpXOyuApWKTlFzrV/` lacks Potassium.exe. Owner may have a working install in another path.
2. **Runtime capture while Potassium is attached** — the mapped-in-RobloxPlayerBeta image can be scraped from live memory for its headers / section layout; combined with stack-walk of `RtlUserThreadStart` → entry-point caller, reveals whether entry came from `NtMapViewOfSection(SEC_IMAGE)` (section-mapped, has image headers at mapping base) vs manual-map (headers often zeroed, section .text/.data at hand-crafted protections).
3. **Byte-dump of packed `Potassium.exe` from an older build** — vault entry says earlier build's injector lived in custom sections `.MQg`/`.a}7`. Those bytes would be at the packed sections' RVAs; still obfuscated, but at least retrievable for unpacker work.

None of these is "another arm". All three are byte-reading.

## 6. Convergent-synthesis implication for iter503 kill

The question "what injection primitive does Potassium use" does not currently carry weight on iter503 debugging — CorvusExec uses SEC_IMAGE full-hollow via Windows.UI.Xaml.dll carrier, and iter503 landed its L6/L8 image-VA layout fix. If Potassium is ALSO SEC_IMAGE-hollow, CorvusExec and Potassium agree on primitive; if Potassium is manual-map, CorvusExec differs. The difference still would not translate to a specific arm unless paired with a bytes-visible behavioral delta post-DllMain — and the convergent-synthesis §2 already lists those behavioral invariants (C1-C7) as the decision surface.

**No arm is justified by this audit alone.** The audit's role is: rule out the DLL-as-self-injector, document what CAN be verified statically, and name the ONE missing artifact (Potassium.exe) that would turn `unknown` into an answer.

---

`DONE primitive=unknown (injector Potassium.exe not on disk; payload DLL alone rules out all in-process self-injection primitives but cannot distinguish SEC_IMAGE-hollow vs manual-map performed by external injector)`
