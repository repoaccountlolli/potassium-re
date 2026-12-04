---
title: Potassium install folder layout
date: 2026-11-29
source: owner screenshots of local install
status: raw observation, not disassembled
---

# Potassium install layout (owner's machine, 2026-11-29)

Owner-provided File Explorer screenshots of Potassium install dir. Screenshots only — no `pefile`/REA this pass. Save as reference for when CorvusExec goes to packaged release.

## Root folder

| Name | Type | Size |
|---|---|---|
| `autoexec` | Shortcut (.lnk) | 2 KB |
| `scripts` | Shortcut (.lnk) | 2 KB |
| `workspace` | Shortcut (.lnk) | 2 KB |
| `Potassium.exe` | Application | 27,835 KB |
| `msvcp140.dll` | VS redist | 545 KB |
| `vcruntime140.dll` | VS redist | 122 KB |
| `vcruntime140_1.dll` | VS redist | 49 KB |
| `bin` | Folder | — |

## bin/ subfolder

| Name | Type | Size |
|---|---|---|
| `Potassium.exe` | Application (inner) | 14,176 KB |
| `Potassium.dll` | Application extension (runtime) | 10,334 KB |
| `Decompiler.exe` | Application | 2,723 KB |

## Observations (unverified, pending REA pass)

1. **Two-exe pattern** — outer `Potassium.exe` (27 MB) at root is probably launcher/updater; `bin/Potassium.exe` (14 MB) is probably GUI/host that spawns injection. Delta 27→14 MB in outer suggests embedded resources (icons, UI bundle, maybe inner payload compressed).
2. **`Potassium.dll` (10 MB)** — runtime/injected DLL. Size matches expected Luau VM fork + sUNC coverage + overlay stack.
3. **Separate `Decompiler.exe`** — standalone bytecode decompiler, not merged into main app. Explains why Potassium's decomp works even if runtime crashes.
4. **MSVC dynamic CRT** (msvcp140 + vcruntime140 redist shipped) — launcher built /MD, not /MT. Inner runtime.dll might still be /MT. Worth checking when we RE it.
5. **Shortcuts at root** (`autoexec` / `scripts` / `workspace`) — point to user-facing data dirs for convenience. User can click without hunting through `bin/` or `%APPDATA%`.
6. **No installer artifact visible** — no `uninstall.exe`, no `installer.log`. Possibly portable/zip install, not MSI.

## Follow-up (when CorvusExec hits packaging)

- Mirror the 2-exe split: outer `CorvusExec.exe` = launcher/updater, `bin/CorvusExec.exe` = GUI host, `bin/runtime.dll` = injected
- Ship `Decompiler.exe` separate — isolates its crashes from main app
- Root-folder shortcuts to autoexec/scripts/workspace = good UX, cheap
- Check whether outer exe is NSIS / 7z self-extract / custom launcher (REA on owner's copy later)
- If we go /MD too, ship the 3 VS redist DLLs alongside (cleaner than static CRT for GUI shell)

## Open questions

- Is outer `Potassium.exe` doing injection itself, or just launching inner?
- Does `bin/Potassium.exe` load `Potassium.dll` as normal LoadLibrary, or is DLL manually-mapped into Roblox from the launcher?
- What's the IPC between launcher ↔ GUI host ↔ injected runtime? WebSocket? Named pipe? Shared memory?
- Does `Decompiler.exe` embed its own Luau VM, or shell out to runtime.dll's decompiler primitive?

Answer these on actual REA pass, not from screenshots.
