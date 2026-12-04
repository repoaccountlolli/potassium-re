---
fork: F183
status: COMPLETE
date: 2026-11-29
---

# F183 STATUS — COMPLETE

Full byte-scan of Potassium.dll (10,548,736 B, SHA256 `e3a3338...233`) for screen-capture evasion APIs.

**Verdict: NEGATIVE.** Zero hits plain OR XOR-0xC4 for:
- `SetWindowDisplayAffinity` / `GetWindowDisplayAffinity`
- `DwmSetWindowAttribute` / `DwmGetWindowAttribute`
- `MagInitialize` / `MagSetWindowFilterList` / `MagSetImageScalingCallback`
- `WDA_EXCLUDEFROMCAPTURE` / `DWMWA_CLOAK` literals
- `dwmapi.dll` / `magnification.dll`

**What IS present**: user32 IMPORT cluster at file-offset `0x4D9F00..0x4DA300` (XOR-0xC4) containing `CreateWindowExW`/`RegisterClassExW`/`DefWindowProcW`/`SetLayeredWindowAttributes`/standard Win32 own-window ImGui backend. `ProggyClean` ImGui font string at `0x437DC5` + `0x47D9E8`. Zero D3D11/DXGI/DwmApi/Magnification/GDI imports.

**Overlay strategy**: Potassium runs ImGui in own standalone top-level window with `WS_EX_LAYERED` transparency. Rendering backend (D3D11) must be set up by loader.exe (per F11 scheme) — not imported by runtime.dll. **NOT invisible to screenshots.**

Deliverable: [2026-11-29-F183-screen-capture.md](2026-11-29-F183-screen-capture.md)
