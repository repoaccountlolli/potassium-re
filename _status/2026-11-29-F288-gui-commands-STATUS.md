---
date: 2026-11-29
scope: F288 GUI command surface + hotkeys + 34 Tauri commands
status: DONE
---

Target: `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe`
Size: 28,502,528 bytes
SHA256: `f598bb944f5b83171dddd29e2633c1be0e37c9e9b1ae7d22d41d4843897259d1`

Deliverable: `2026-11-29-F288-gui-commands.md` — byte-cited, under budget.

**36 Tauri commands** recovered from two contiguous `.rodata` clusters (A `0x0148a608`, B `0x015f67c8`). Full table of commands + families + params in final report. Hotkey mechanism = muda-0.19.2 menu accelerators (NOT `RegisterHotKey`, NOT global-shortcut plugin). Autoexec path confirmed: `%LOCALAPPDATA%\Potassium\scripts\autoexec\`. 5 IDE integrations: claude-code, codex, cursor, vscode, Potassium-self.
