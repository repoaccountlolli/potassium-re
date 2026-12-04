---
date: 2026-11-29
kind: binary-forensic
fork: F183
scope: screen-capture evasion / window invisibility to screenshots
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
size: 10,548,736 bytes
verdict: NEGATIVE — Potassium does NOT set any screen-capture-evasion API
---

# F183 — Screen-capture evasion check

## Headline

**Potassium.dll carries ZERO screen-capture-exclusion APIs at rest** (plain or XOR-0xC4):

| API | Purpose | plain hits | XOR-C4 hits |
|---|---|---|---|
| `SetWindowDisplayAffinity` | WDA_EXCLUDEFROMCAPTURE=0x11 exclusion | **0** | **0** |
| `GetWindowDisplayAffinity` | Query affinity | 0 | 0 |
| `DwmSetWindowAttribute` | DWMWA_CLOAK cloak-from-screen | 0 | 0 |
| `DwmGetWindowAttribute` | — | 0 | 0 |
| `MagInitialize` | Magnifier filter-list capture bypass | 0 | 0 |
| `MagSetWindowFilterList` | — | 0 | 0 |
| `MagSetImageScalingCallback` | — | 0 | 0 |
| `WDA_EXCLUDEFROMCAPTURE` literal string | — | 0 | 0 |
| `DWMWA_CLOAK` literal string | — | 0 | 0 |
| DLL `dwmapi.dll` | — | 0 | 0 |
| DLL `magnification.dll` | — | 0 | 0 |

Verified by direct byte-scan of the full 10,548,736-byte image (plain + XOR-0xC4 single-key).

## What IS present

**Standalone-window overlay surface** — user32 IMPORT cluster XOR-0xC4 encoded at file-offset range `0x4D9F00 .. 0x4DA300`:

| XOR-C4 decoded @ file_off | API |
|---|---|
| `0x4DA192` | `RegisterClassExW` |
| `0x4DA1CA` | `CreateWindowExW` |
| `0x4DA288` | `DefWindowProcW` |
| `0x4DA21A` | `SetWindowPos` |
| `0x4DA172` | `ShowWindow` |
| `0x4DA0D0` | `SetLayeredWindowAttributes`  ← **transparency, not capture evasion** |
| `0x4DA076` | `SetWindowLongW` |
| `0x4DA1F2` | `SetWindowLongP(tr)` |
| `0x4DA1DC` | `EnumDisplayMonitors` |
| `0x4DA152` | `GetMonitorInfoW` |
| `0x4DA0FA` | `GetForegroundWindow` |
| `0x4DA02C` | `SetForegroundWindow` |
| `0x4DA0B0` | `BringWindowToTop` |
| `0x4DA0C4` | `SetFocus` |
| `0x4DA110` | `GetKeyboardLayout` |
| `0x4DA124` | `TrackMouseEvent` |
| `0x4DA180` | `WindowFromPoint` |
| `0x4DA1B8` | `ScreenToClient` |
| `0x4DA140` | `ClientToScreen` |
| `0x4DA066` | `GetClientRect` |
| `0x4DA088`/`0x4DA0A2` | `SetCursor` / `LoadCursorW` |
| `0x4DA094` | `SetCapture` |
| `0x4DA042` | `ReleaseCapture` |
| `0x4DA164` | `GetCapture` |
| `0x4DA020` | `IsIconic` |
| `0x4DA136` | `IsChild` |
| `0x4DA054` | `IsWindowUnicode` |
| `0x4DA1A6` | `SetWindowTextW` |
| `0x4DA0EE` | `GetPropA` |
| `0x4DA004` | `ReleaseDC` |
| `0x4D9FF4` | `GetCursorPos` |
| `0x4DA010` | `SetCursorPos` |

Plus clipboard group (`OpenClipboard`/`CloseClipboard`/`EmptyClipboard`/`GetClipboardData`/`SetClipboardData`).

**ImGui payload** — `ProggyClean` default font string XOR-C4 encoded at `0x437DC5` and `0x47D9E8` (confirms F65 ImGui blob is wired up as the UI renderer).

## What is absent

- **0** direct D3D11 symbols at rest: no `d3d11.dll`, `dxgi.dll`, `d3dcompiler*`, `D3D11CreateDevice`, `CreateDXGIFactory*`, `IDXGISwapChain`, `Present` plain/XOR-C4
- **0** OpenGL symbols: no `opengl32.dll`, `wglCreateContext`, `glClear`
- **0** GDI draw APIs
- **0** DWM composition APIs
- **0** MinHook/Detours markers; no `Hook_Present`/`oPresent` strings

## Overlay strategy (inferred from bytes)

Potassium runs ImGui in its **own standalone top-level window**, not an in-process D3D11 Present-hook overlay on the host. Evidence:

1. Full `RegisterClassExW` + `CreateWindowExW` + `DefWindowProcW` triangle present → owns a window class + Win32 message pump.
2. `SetLayeredWindowAttributes` present → the window is `WS_EX_LAYERED` for alpha-blended transparency (click-through or translucent chrome).
3. No D3D11/DXGI imports → rendering backend is **not** DirectX-Present-hook. Candidates:
   a) ImGui WIN32+GDI software rasterizer backend (uncommon but exists), or
   b) D3D11 DLL resolved lazily via loader.exe's XOR-C4 IAT path (per F11 the resolver lives in loader.exe; d3d11.dll strings may appear there instead of here), or
   c) Delegated to a sibling process (e.g. loader-side renderer) over IPC.

Most likely (b) given F11's loader-side resolver model — D3D11 symbol names would be in loader.exe, not Potassium.dll. But the Potassium.dll binary alone **cannot** render a D3D11 overlay; whatever rendering happens is set up externally and the D3D11 device handles are passed in.

Cross-reference F124 ("no in-process drawing", "no GDI draw surface" inference) — confirmed by this scan.

## Confirmation that 0x11 literals ≠ WDA_EXCLUDEFROMCAPTURE

Since `SetWindowDisplayAffinity` is **absent from imports**, the 0x11 immediate cannot be a WDA argument anywhere in `.text`. For reference:

- `mov ecx, 0x11` (B9 11 00 00 00): 104 hits — generic enum/size constants, not WDA.
- `mov edx, 0x11` (BA 11 00 00 00): 3 hits — would be 2nd arg to WDA but no call target to resolve.

## Phase-C implication for CorvusExec

- **Do NOT set `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE=0x11)` on the runtime's window.** Potassium doesn't, so matching Potassium's posture means leaving the Corvus overlay window visible in screenshots/screen recordings. Setting it would be a visibility delta vs the reference binary.
- A user who wants screen-capture evasion must do it in the **external loader/UI process** (corvus_external/Tauri), not in `runtime.dll`.
- The overlay window itself (if we build one in runtime) matches Potassium by using `WS_EX_LAYERED` + `SetLayeredWindowAttributes` for transparency only.
- Rendering backend: match via loader-side D3D11 bootstrap (pass device/context handles into runtime via post-load bridge) rather than runtime.dll importing d3d11.dll directly.

## Byte-citing

All byte-cites re-verified this session via raw file-read of the 10,548,736-byte image. Script: `scratchpad/f183_scan.py` + `f183_scan2.py` + `f183_scan3.py` (parent session scratchpad). XOR key = `0xC4` single-byte, matches prior-fork F07/F11 scheme.
