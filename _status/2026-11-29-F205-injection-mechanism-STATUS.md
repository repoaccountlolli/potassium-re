---
fork: F205
task: Potassium.exe injection mechanism into RobloxPlayerBeta
status: COMPLETE
started: 2026-11-29
finished: 2026-11-29
deliverable: 2026-11-29-F205-injection-mechanism.md
---

**Verdict: Potassium.exe is NOT the injector.**

Audited 28 imported DLLs / 494 named fns. **Zero** classic injection primitives:
- MISSING: SetWindowsHookEx, DebugActiveProcess, NtResumeThread, ResumeThread, NtQueueApcThread, QueueUserAPC, RegSetValueEx (only Reg*READ*), VirtualAllocEx, WriteProcessMemory, CreateRemoteThread, NtMapViewOfSection, NtCreateThreadEx, NtCreateSection
- PRESENT but local-only: CreateProcessW, OpenProcess, DuplicateHandle, VirtualProtect (no Ex), LoadLibrary*, GetProcAddress, ShellExecuteW

All six vectors on the shortlist (a-f) ruled out. Potassium.exe = Tauri Rust UI launcher (matches F88/F129/F176). Injection happens elsewhere — candidates for follow-up: **Decompiler.exe (2.8MB in bin/)**, external pre-launch loader not shipped in this install, DLL side-load via search-order (requires pathing not possible from `bin/`).

imphash: `f74d89b5b630e867387f7f9e4c5b1454` · SHA256: `f598bb944f5b83171dddd29e2633c1be0e37c9e9b1ae7d22d41d4843897259d1` · delay imports: none.
