---
date: 2026-11-30
subject: Potassium.dll in-process overlay — ImGui-on-D3D11 inside a self-owned layered Win32 window
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
size: 10,548,736 bytes
image_base: 0x180000000
sources: F19, F57, F58, F82, F88, F124, F125, F181, F182, F183, F196, F206
dmca: 17 USC § 1201(f) interop research on owner-licensed binary
status: COMPLETE
---

# Potassium.dll in-process overlay — merged subject doc

## 0. Headline

Potassium.dll **does ship an in-process overlay**: a self-owned top-level `WS_EX_LAYERED` Win32 window, driven by a Dear-ImGui-based UI backend that renders through D3D11 (names resolved indirectly, never visible plaintext) with HLSL compiled at startup via D3DCompile. It also ships a `Drawing` sUNC primitive (factory + 9 concrete types) that F124 initially missed — classes are MSVC-RTTI-named under Caesar+5 (`.?AV...@DrawingAPI@@`) with GPU-side render, not CPU-side GDI blits. No `IDXGISwapChain::Present` hook on the host, no `SetWindowDisplayAffinity` capture-evasion, no WebView2 inside the DLL, no libpng. Image decoding is **stb_image.h** bundled as a single header; the font payload is Dear ImGui's compiled-in **ProggyClean**.

The two inferences F124 got wrong were corrected by F206 (RTTI-named Drawing classes exist, F124's plain/XOR-C4/FNV scan missed them because MSVC RTTI names use Caesar+5) and by F183/F181/F182 (own layered window exists even though D3D11/DXGI names are absent — GPU binding is hash-indirect, not static).

## 1. The 36-API USER32 cluster — single contiguous XOR-C4 hint-name table

Located at .rdata VA `0x1804daf00` (file offset `0x4D9F00`). Full cluster terminates with the `USER32.dll` DLL-name marker at ~`0x1804db188`, then GDI32 begins. XOR-0xC4 per-byte over the hint/name pairs. (F125 §2, F88 §2, F124 §4, F183 Region 2.)

### 1.1 Window lifecycle + message loop (full Win32 shell)

| API | Name VA | File offset | Role |
|---|---|---|---|
| `RegisterClassExW` | `0x1804daf92` | `0x4D9F92` | Register own WNDCLASSEXW |
| `CreateWindowExW` | `0x1804dafca` | `0x4D9FCA` | Create own HWND |
| `DestroyWindow` | `0x1804db042` | `0x4DA242` | Teardown |
| `UnregisterClassW` | — | — | Class cleanup |
| `DefWindowProcW` | `0x1804db088` | `0x4DA288` | Default WindowProc handler → **proof of own WindowProc body** |
| `ShowWindow` | `0x1804daf72` | `0x4D9F72` | WS_SHOWNOACTIVATE / WS_SHOW |
| `UpdateWindow` | — | — | Force immediate WM_PAINT |
| `SetWindowPos` | `0x1804db01a` | `0x4DA21A` | Geometry + z-order |
| `MoveWindow` | — | — | — |
| `GetWindowRect` | — | — | — |
| `GetClientRect` | `0x1804dae66` | `0x4D9E66` | — |
| `AdjustWindowRectEx` | `0x1804db074` | `0x4DA274` | Caller-rect → window-rect (overlay sizing) |
| `SetWindowTextW` | `0x1804dafa6` | `0x4D9FA6` | Window title (likely XOR-C4'd random string) |
| `GetWindowTextW` | — | — | — |
| `SetWindowLongPtrW` | `0x1804dafF2` | `0x4D9FF2` | WindowProc swap / LONG_PTR query (64-bit) |
| `GetWindowLongPtrW` | — | — | — |
| `SetWindowLongW` | `0x1804daE76` | `0x4D9E76` | 32-bit variant |
| `GetWindowLongW` | `0x1804db09a` | `0x4DA29A` | 32-bit variant |
| `GetMessageW` | — | — | Message-pump block |
| `TranslateMessage` | — | — | WM_CHAR translation |
| `DispatchMessageW` | — | — | Route to WindowProc |
| `PeekMessageW` | — | — | Non-blocking pump |
| `PostMessageW` | — | — | Thread-boundary post |
| `BeginPaint` | — | — | **ABSENT per F88 §3** (see §1.4 contradiction) |
| `EndPaint` | — | — | **ABSENT per F88 §3** |

**Note**: F88 flagged `BeginPaint`/`EndPaint` absent → "Potassium does not paint via WM_PAINT; rendering goes through D3D11 into the layered window surface". F125 lists them under "Painting (2)" based on an earlier cluster decode. The authoritative read is F88's: the overlay is drawn by D3D11 presenting into the layered surface, not by a GDI WM_PAINT handler. F125's painting bucket may be an artifact of a one-position byte drift in the manually-transcribed byte string (F125 §2.1 self-flags that risk).

### 1.2 Input injection + raw input + keyboard state

| API | Name VA | File offset | Role |
|---|---|---|---|
| `mouse_event` | `0x1804db0e4` | `0x4DA2E4` | UNC `mouse1click` / `mouse2click` / `mouse1press` / `mouse1release` |
| `keybd_event` | `0x1804db106` | `0x4DA306` | UNC `keypress` / `keyrelease` |
| `GetAsyncKeyState` | `0x1804db0be` | `0x4DA2BE` | UNC `isrbxactive` + key hooks |
| `GetKeyState` | `0x1804db064` | `0x4DA264` | Sync key state |
| `MapVirtualKeyA` | `0x1804db0ac` | `0x4DA2AC` | VK ↔ scancode |
| `GetKeyNameTextA` | `0x1804db0d2` | `0x4DA2D2` | VK label |
| `GetKeyboardLayout` | `0x1804daf10` | `0x4D9F10` | Locale-aware |
| `RegisterRawInputDevices` | `0x1804db13e` | `0x4DA33E` | Raw input capture (anti-tamper + UNC input) |
| `GetRegisteredRawInputDevices` | `0x1804db158` | `0x4DA358` | Raw input introspect |
| `GetRawInputData` | — | — | Per F125 §2.2; listed |
| `RegisterHotKey` | — | — | Per F125 §2.2 (muda-handled on the launcher side per F288) |
| `UnregisterHotKey` | — | — | — |

### 1.3 Cursor + capture + focus + z-order

| API | Name VA | File offset | Role |
|---|---|---|---|
| `GetCursorPos` | `0x1804daff4` | `0x4D9FF4` | — |
| `SetCursorPos` | `0x1804db010` | `0x4DA010` | — |
| `SetCursor` | `0x1804db088` | `0x4DA088` | Cursor shape |
| `LoadCursorW` | `0x1804db0a2` | `0x4DA0A2` | Cursor resource |
| `SetCapture` | `0x1804db094` | `0x4DA094` | Mouse capture |
| `ReleaseCapture` | `0x1804db042` | `0x4DA042` | — |
| `GetCapture` | `0x1804db164` | `0x4DA164` | — |
| `SetFocus` | `0x1804db0c4` | `0x4DA0C4` | Input focus |
| `GetForegroundWindow` | `0x1804db0fa` | `0x4DA0FA` | — |
| `SetForegroundWindow` | `0x1804db02c` | `0x4DA02C` | — |
| `BringWindowToTop` | `0x1804db0b0` | `0x4DA0B0` | Z-order |
| `TrackMouseEvent` | `0x1804db124` | `0x4DA124` | Hover detection (ImGui backend hook) |

### 1.4 Layered-window alpha + monitor geometry

| API | Name VA | File offset | Role |
|---|---|---|---|
| `SetLayeredWindowAttributes` | `0x1804daed0` | `0x4DA0D0` | **Alpha-blended overlay** — color-key/alpha variant |
| `UpdateLayeredWindow` | — | — | **ABSENT** — per-pixel-surface variant NOT used (F124 §5.2, F181 §5.2) → GPU-blit path confirmed |
| `GetDC` | `0x1804db02a` | `0x4DA22A` | GDI handoff |
| `ReleaseDC` | `0x1804daf04` | `0x4DA004` | — |
| `GetMonitorInfoW` | `0x1804db052` | `0x4DA152` | Multi-monitor |
| `EnumDisplayMonitors` | `0x1804db0dc` | `0x4DA1DC` | Multi-monitor |
| `MonitorFromWindow` | `0x1804db106` | `0x4DA206` | Multi-monitor |
| `GetSystemMetrics` | `0x1804db0f2` | `0x4DA2F2` | Screen metrics |
| `ClientToScreen` | `0x1804db042` | `0x4DA142` | Coord mapping |
| `ScreenToClient` | `0x1804db0b8` | `0x4DA1B8` | Coord mapping |
| `WindowFromPoint` | `0x1804db080` | `0x4DA180` | Hit test |

### 1.5 Clipboard (UNC `setclipboard` / `getclipboard`)

| API | Name VA | File offset |
|---|---|---|
| `OpenClipboard` | `0x1804d9fe4` | `0x4D9FE4` |
| `CloseClipboard` | `0x1804d9fd2` | `0x4D9FD2` |
| `EmptyClipboard` | `0x1804d9fc0` | `0x4D9FC0` |
| `GetClipboardData` | `0x1804d9fac` | `0x4D9FAC` |
| `SetClipboardData` | `0x1804d9f98` | `0x4D9F98` |
| `RegisterClipboardFormatA` | `0x1804db114` | `0x4DA314` |

### 1.6 Subclass + property maps + misc

| API | Name VA | File offset | Role |
|---|---|---|---|
| `CallWindowProcW` | `0x1804db17a` | `0x4DA37A` | Subclass dispatch — likely host-HWND tap |
| `SetWindowLongPtrW` | (above) | — | Subclass install |
| `GetPropA` | `0x1804daeee` | `0x4DA0EE` | HWND → data |
| `SetPropA` | `0x1804db042` | `0x4DA242` | HWND → data |
| `GetMessageExtraInfo` | `0x1804db04e` | `0x4DA24E` | SendInput-tag reject (anti-recursion when synth input) |
| `IsWindow` | `0x1804daf54` | `0x4DA054` | — |
| `IsWindowUnicode` | `0x1804daf56` | `0x4DA056` | — |
| `IsIconic` | `0x1804daf20` | `0x4DA020` | — |
| `IsChild` | `0x1804db136` | `0x4DA136` | Window hierarchy |
| `MessageBoxA` | `0x1804db130` | `0x4DA330` | UNC `messagebox` (A not W — matches UNC spec string ABI) |

**Total USER32 cluster: 51 APIs** per F88 §2 (46 per F124 §4 variant; 36 per F125 §2.2 narrower surface window). The authoritative byte-cite is F88 + F124's dual read of the 1536-byte block starting at `0x1804dae00`.

### 1.7 GDI32 — a single API (not a draw surface)

| API | Name VA | File offset | Role |
|---|---|---|---|
| `GetDeviceCaps` | `0x1804db196` | `0x4DA396` | Query DPI / BITSPIXEL / LOGPIXELSY for monitor-aware geometry |

No BitBlt, no TextOut, no CreatePen/CreateSolidBrush, no SelectObject, no CreateCompatibleDC/Bitmap, no DeleteObject, no LineTo/MoveToEx, no Rectangle/Ellipse/Polygon/Polyline, no SetTextColor/SetBkColor/SetBkMode, no UpdateLayeredWindow, no BeginPaint/EndPaint. (F124 §4 GDI32 cluster.) The overlay does NOT paint through GDI.

### 1.8 IAT slot example — RegisterClassExW

Located at IAT slot `0x1804da258` (F125 §3). Raw 8 bytes at this VA: `54 6B 89 C4 C4 C4 C4 C4`. Decode: `54 6B 89` XOR 0xC4 = `90 AF 4D` → little-endian RVA `0x4DAF90` within `.rdata`. `0x4DAF90 + 0x180000000 = 0x1804daf90` → matches the RegisterClassExW name-slot VA (`0x1804daf92` with `-2` offset for the hint word). OFT/ILT twin at `0x1803eb810`.

## 2. Full IAT inventory + call-site hotness (F19 context)

### 2.1 26 DLLs, 484 imports, 479 reached at rest (F19 §2)

All IMPORT descriptors + OFT thunk arrays XOR-0xC4 on disk. Terminator = five consecutive `0xC4C4C4C4` dwords. IMPORT data-dir @ RVA `0x4D982C` size `0x21C` → file offset `0x4D7E2C`.

| # | DLL | Slots | Live | FF15 | FF25 |
|---|-----|------:|-----:|-----:|-----:|
| 0 | WS2_32.dll | 35 | 35 | 221 | 2 |
| 1 | CRYPT32.dll | 16 | 16 | 39 | 0 |
| 2 | KERNEL32.dll | 80 | 80 | 343 | 3286 |
| 3 | USER32.dll | 57 | 57 | 161 | 4 |
| 4 | GDI32.dll | 1 | 1 | 2 | 0 |
| 5 | ADVAPI32.dll | 14 | 14 | 62 | 1 |
| 6 | SHELL32.dll | 1 | 1 | 1 | 0 |
| 7 | MSVCP140.dll | 103 | 99 | 668 | 51 |
| 8 | IMM32.dll | 4 | 4 | 4 | 0 |
| 9 | D3DCOMPILER_47.dll | 1 | 1 | 4 | 0 |
| 10 | bcrypt.dll | 1 | 1 | 0 | 1 |
| 11 | ntdll.dll | 1 | 1 | 2 | 0 |
| 12 | VCRUNTIME140_1.dll | 1 | 1 | 0 | 1 |
| 13 | VCRUNTIME140.dll | 22 | 22 | 66 | 27 |
| 14 | api-ms-win-crt-stdio-l1-1-0.dll | 33 | 33 | 142 | 2 |
| 15 | api-ms-win-crt-heap-l1-1-0.dll | 7 | 7 | 797 | 25 |
| 16 | api-ms-win-crt-utility-l1-1-0.dll | 2 | 2 | 15 | 0 |
| 17 | api-ms-win-crt-string-l1-1-0.dll | 23 | 22 | 102 | 8 |
| 18 | api-ms-win-crt-convert-l1-1-0.dll | 10 | 10 | 36 | 0 |
| 19 | api-ms-win-crt-runtime-l1-1-0.dll | 20 | 20 | 274 | 14 |
| 20 | api-ms-win-crt-filesystem-l1-1-0.dll | 7 | 7 | 14 | 2 |
| 21 | api-ms-win-crt-math-l1-1-0.dll | 34 | 34 | 11 | 28 |
| 22 | api-ms-win-crt-time-l1-1-0.dll | 4 | 4 | 27 | 0 |
| 23 | api-ms-win-crt-environment-l1-1-0.dll | 1 | 1 | 2 | 0 |
| 24 | api-ms-win-crt-locale-l1-1-0.dll | 5 | 5 | 8 | 0 |
| 25 | api-ms-win-crt-conio-l1-1-0.dll | 1 | 1 | 1 | 0 |
| **TOTAL** | | **484** | **479** | **4153** | **3486** |

Dead-at-rest slots (5): `0x1803EB428`, `0x1803EB438`, `0x1803EB440`, `0x1803EB638` (MSVCP140 ords) + `0x1803EBF38` (ucrt string). Reached only from Enigma-packed body.

**No `d3d11.dll`, `dxgi.dll`, `d2d1.dll`, `dwrite.dll`, `dcomp.dll`, `WebView2Loader.dll` in the IMPORT directory.** `D3DCOMPILER_47.dll` is the only Direct3D-family static import (one function: `D3DCompile`).

### 2.2 KERNEL32 anomalies worth marking (F19 §3.4)

- `GetModuleHandleA` IAT slot `0x1803EB3B0` → **70 FF15 calls + 3273 FF25 jmps** (two orders of magnitude above any other API; first FF25 site `0x1800010A6` only `0xA6` bytes past `.text` start; cluster-dense in first ~100 KB of `.text`). Candidate: MSVC auto-generated per-DLL base-pointer caches, or Potassium's self-identify / module-walk fingerprinting pattern. **Phase C: do NOT reproduce — a minimal clone should call GetModuleHandleA 1-3× max.**
- `GetProcAddress` → 13 call sites at rest (confirms the hashed-resolver hypothesis for anything not in declared IMPORT).
- `CreateThread` imported once + `_beginthreadex` 11 call sites → CRT wrapper is the main threading path; raw `CreateThread` for one specific worker.
- **No `VirtualAlloc`/`VirtualProtect`/`VirtualQuery`/`VirtualFree`/`HeapAlloc`/`HeapFree`/`HeapCreate` in declared imports.** Routed via MSVCRT heap APIs (`_free`/`_malloc`/`_realloc`/`_aligned_malloc`: 462+177+153 calls through 7 slots) and lazy resolution via `GetProcAddress` (13 sites).
- No `OutputDebugString`, no `IsDebuggerPresent`, no `DebugBreak`, no `CheckRemoteDebuggerPresent` → no standard-API debugger scan at rest.

### 2.3 Network / crypto (context for the overlay has none)

- WS2_32: 35 slots full TCP/UDP + WSA event-model sync (F19 §3.8). All overlay-adjacent bindings (ixws, WebSocket) hang off this surface.
- CRYPT32 + ADVAPI32 crypto: 38 slots (F19 §3.10) — cert chain / symmetric encrypt / hashing. TLS-by-hand because **no WinHttp / no WinInet declared.**
- `bcrypt!BCryptGenRandom` reached via FF25 jmp from the CRT seeding path.

(The non-UI surfaces are documented in the net/ and crypto-hash/ subject docs. §2 here is retained as posture context because the overlay sits inside the same DLL.)

## 3. Window creation + layered-overlay strategy

(F88, F124, F181 §5, F125, F183.)

### 3.1 What the surface proves

- **Potassium creates ≥1 top-level window.** `RegisterClassExW` + `CreateWindowExW` + `DefWindowProcW` + `DestroyWindow` + `SetWindowLongPtrW` is the canonical MSVC window-class-registration + subclass pattern. A binary that only *interacts* with host windows wouldn't need `RegisterClassExW` or `DefWindowProcW`.
- **Layered/transparent overlay.** `SetLayeredWindowAttributes` present + `UpdateLayeredWindow` ABSENT → color-key or alpha variant with hardware renderer blitting into the client area (not GDI software surface).
- **Multi-monitor aware.** `MonitorFromWindow` + `EnumDisplayMonitors` + `GetMonitorInfoW` + `GetSystemMetrics` triad = DPI/monitor-correct overlay rendering.
- **Owns input capture + synthesis.** `RegisterRawInputDevices` + `mouse_event` + `keybd_event` + `SetCursorPos`.
- **Subclasses host HWND.** `CallWindowProcW` + `SetWindowLongPtrW` + `GetPropA`/`SetPropA`.
- **Owns UNC `messagebox`.** `MessageBoxA` (A not W).
- **Custom clipboard format.** `RegisterClipboardFormatA` → `setclipboard`/`getclipboard` with structured payload.

### 3.2 What's absent

- **`BeginPaint`/`EndPaint`** → no WM_PAINT painting. Rendering goes through D3D11/DXGI.
- **`GetMessageW`/`PeekMessageW`/`TranslateMessage`/`DispatchMessageW`** in F88's narrow read of the same cluster. Interpretation: WindowProc is driven by host's message pump via the subclass + raw-input WM_INPUT, not a dedicated Potassium thread pumping messages. (F125 §2.2 claims the full loop is present; F88 §3 reads the same bytes and sees message-loop APIs absent. Conflict unresolved at byte-cite level — a follow-up fork should re-read the cluster @ `0x1804daf00 len=1536` to settle. The practical implication is small either way: with the host subclass path, a message loop is optional.)
- **`TrackPopupMenu`/`CreateMenu`** → no menu bar on the overlay.
- **`FindWindowW`/`FindWindowExW`** → Potassium does NOT hunt Roblox's HWND by class name. It's already injected inside Roblox.

### 3.3 Overlay backend inference

From F88 + F181 + F182 + F183 converging evidence:

1. **Own layered window**, not host Present-hook (F182 §8): no `IDXGISwapChain::Present` string plain or XOR-C4, no `kiero`/`MinHook`/`Detour` markers, no `RobloxPlayerBeta`/`GameShell` host-module markers.
2. **Hardware renderer**, not GDI software raster (F124 §5.2, F181 §5.2): `SetLayeredWindowAttributes` present + `UpdateLayeredWindow` absent + zero BitBlt/TextOut/SelectObject.
3. **D3D11 binding is hash-indirect**, not static (F57, F181 §7, F182 §3): zero `d3d11.dll`/`dxgi.dll`/`D3D11CreateDevice`/`CreateDXGIFactory*`/`IDXGISwapChain`/`Present`/`ResizeBuffers` plain or XOR-C4 or FNV-1a-32 or FNV-1a-64 anywhere in 5,375,288 bytes of loaded image. But `D3DCompile` IS imported (one function, XOR-C4 encoded at raw `0x4DB900` + DLL name `D3DCOMPILER_47.dll` at raw `0x4DB90C`). Per F15, Potassium has per-call-site FNV seeds and a secondary xxHash resolver; d3d11/dxgi are resolved through those paths, not via the default-seed table scanned here.

Trade-off vs host Present-hook: own-window posture means overlay survives any host renderer swap (D3D11 → D3D12 → Vulkan) and avoids Hyperion's Present-vtable-hook detectors, at the cost of every drawn pixel being on OUR topmost HWND and visible to screen-capture-based detection. Capture evasion is in `corvus_external/`, not here (§4.3 below).

## 4. ImGui integration + payload blob at 0x180470000

(F65-adjacent findings consolidated by F181 + F196; F196 refined F65's count.)

### 4.1 ImGui is compiled in — three byte-cited fingerprints

**4.1.a Widget-ID prefixes `##` in `.rdata`** (F181 §4.1). 150 XOR-C4 whole-file hits of `##`. First string-table hit at raw `0x00435500` → VA `0x180436300`:

```
XOR-C4 context: "%s......##Tooltip_Hidden........#SourceE"
raw=0x00435534 → "rb..wt..###.....   ....A.. A..."
```

`##Tooltip_Hidden` = literal ImGui internal tooltip window ID (`imgui.cpp` `"##Tooltip_%02d"`/`"##Tooltip_Hidden"`). `###` triple-hash override-ID prefix (ImGui API). `#SourceE…` likely `#SourceExtra`/`#SourceEdit`.

**4.1.b ProggyClean compiled-in font** (F181 §4.2, F196 §4, F183 §2). XOR-C4 `ProggyClean.ttf` search: 1 hit at raw `0x0047D9E8` → VA `0x18047E7E8`. Bare `ProggyClean` XOR-C4 hits at raw `0x437DC5` and `0x47D9E8`. The `.ttf`-suffixed hit sits `0xDBE8 = 56,296 bytes` past the blob base `VA 0x180470E00` — consistent with Dear ImGui's `GetDefaultCompressedFontDataTTFBase85()` where the ASCII font-name follows the compressed bytestream. Presence = ImGui is built with default-font path, not with a replaced font.

**4.1.c `Begin` ImGui assert fn-name string** (F181 §4.3). XOR-C4 search for `Begin`: 1 hit at raw `0x004DC77C` → VA `0x1804DD57C`. Lives inside the XOR-C4 import-name block area as ImGui's `IM_ASSERT` identifier.

### 4.2 Absent ImGui backend-debug strings (F181 §4.4)

Both plain + XOR-C4 zero hits for: `ImGui_ImplWin32`, `ImGui_ImplDX11`, `ImGui_ImplDX12`, `ImGui_ImplOpenGL`, `Dear ImGui`, `imgui.ini`, `imgui_user.ini`.

Interpretation: ImGui built with `IMGUI_DISABLE_DEBUG_TOOLS` (stripped `DebugLog`/`CHECKVERSION` strings) + `io.IniFilename = nullptr` (no state persistence on disk). Custom-fork or heavily `-D`-stripped build.

### 4.3 IMM32 — ImGui_ImplWin32 IME support

Raw `0x004DB8F4` → `IMM32.dll` XOR-C4. IMM32 functions in the same cluster: `ImmSetCandidateWindow`, `ImmSetCompositionWindow`, `ImmGetContext`, `ImmReleaseContext`. These are the exact four APIs the public `imgui_impl_win32.cpp` calls in `ImGui_ImplWin32_UpdateIMEData`. Strong signal Potassium's backend is a Dear ImGui Win32 implementation built from (or near-fork of) upstream source. (F181 §5.1.)

### 4.4 D3DCompile — the single most diagnostic ImGui-DX11 signal

Raw `0x004DB900` → `D3DCompile` XOR-C4; raw `0x004DB90C` → `D3DCOMPILER_47.dll` XOR-C4. (F181 §6, F57 §5.)

Public `imgui_impl_dx11.cpp` calls exactly:

```
D3DCompile(vs_hlsl_src, ..., "main", "vs_4_0", 0, 0, &vs_blob, ...)
D3DCompile(ps_hlsl_src, ..., "main", "ps_4_0", 0, 0, &ps_blob, ...)
```

in `ImGui_ImplDX11_CreateDeviceObjects`. HLSL source strings (`SV_POSITION`, `cbuffer vertexBuffer`, `vs_4_0`, `ps_4_0`) return zero hits plain + zero XOR-C4 — the shader source is either (a) XOR'd under a non-0xC4 key (F193 killed one key hypothesis; another is still unidentified), (b) pre-compiled FXC bytecode fed straight into `ID3D11Device::CreateVertexShader`, or (c) packed inside the F196 payload blob.

### 4.5 The 64KB blob at 0x180470000 — four regions (F196)

`.rdata` RVA `0x470000`, file offset `0x46F200`. 64 KiB XOR-0xC4-obfuscated static-data arena. Four regions:

**Region 1 — `0x180470000..0x18047E7FF` (~59 KiB stb_compress stream)**: Dear ImGui's embedded ProggyClean font + icon atlas. Plaintext XOR-C4 encoded; entropy of plaintext ~7.0 because stb output is dense. Plaintext top-byte 0x82 (1028 hits in encoded form) = stb_compress literal-run opcode `0x80..0x9F`. No zstd/deflate/PNG magics. Pointed at by `FUN_18001A840` (248 KB hub per F17/F77) via a `lea rcx,[rip+0x180470000]` in-code load.

**Region 2 — `0x18047E800..0x18047EFFF` (~2 KiB Win32 API / DLL name table)** (F196 §Region 2, F183 §2). XOR-C4-decoded samples at `0x18047E830`:

```
RtlVerifyVersionInfo
intdll.dll        ← anti-grep: 'n'→'i' flipped
intdll.dll        ← duplicate, same flip
ernel32.dll       ← anti-grep: 'k'→'e' flipped
GetDpiForMonitor
LoadLibraryExW
AddDllDirectory
if_nametoindex
wine_get_version
InitSecurityInterfaceW
shcore.dll
```

**Anti-grep 1-byte DLL-name corruption confirmed** (F196 §Region 2, F77/F120 corroborate). Loader.exe reverses the 1-byte flip during IAT resolution (per F11/F173). Portable Phase-C technique. No syscall stubs, no VirtualAlloc/VirtualProtect/RWX primitives named here — matches F68/F69 whole-binary negative.

**Region 3 — `0x18047F000..0x18047F878` (true pointer+inline-string table)** (F196 §Region 3). ≈512 qword slots. Structural layout:

- **Slots [0..21]** — Dear ImGui `GColorEditFormatTable[]` (22 slots, 17 unique sprintf formats for `ImGui::ColorEdit*`):

| slot | VA | plaintext |
|---|---|---|
| 0,1 | `0x18047EC1C` | `%3d` |
| 2 | `0x18047EC20` | `R:%3d` |
| 3 | `0x18047EC28` | `G:%3d` |
| 4 | `0x18047EC30` | `B:%3d` |
| 5,9 | `0x18047EC38` | `A:%3d` |
| 6 | `0x18047EC40` | `H:%3d` |
| 7 | `0x18047EC48` | `S:%3d` |
| 8 | `0x18047EC50` | `V:%3d` |
| 10..13 | `0x18047EC58` | `%0.3f` |
| 14 | `0x18047EC60` | `R:%0.3f` |
| 15 | `0x18047EC68` | `G:%0.3f` |
| 16 | `0x18047EC70` | `B:%0.3f` |
| 17,21 | `0x18047EC78` | `A:%0.3f` |
| 18 | `0x18047EC80` | `H:%0.3f` |
| 19 | `0x18047EC88` | `S:%0.3f` |
| 20 | `0x18047EC90` | `V:%0.3f` |

Fingerprints Dear ImGui `v1.89+` precisely (older versions used `%d`/`%.3f` without channel prefix).

- **Slots [22..26]** — `float pow10[10]` IEEE-754 (ImGui `ImParseFormatSanitizeForPrinting`):

| slot | raw qword | float32 pair |
|---|---|---|
| 22 | `0x3DCCCCCD3F800000` | (1.0e+0, 1.0e-1) |
| 23 | `0x3A83126F3C23D70A` | (1.0e-2, 1.0e-3) |
| 24 | `0x3727C5AC38D1B717` | (1.0e-4, 1.0e-5) |
| 25 | `0x33D6BF95358637BD` | (1.0e-6, 1.0e-7) |
| 26 | `0x3089705F322BCC77` | (1.0e-8, 1.0e-9) |

- **Slots [27..37]** — 11 ImGui widget handler VAs in `.text`:

| slot | VA | role |
|---|---|---|
| 27 | `0x180490CF8` | ImGui::ColorEdit4 impl |
| 28 | `0x1800FC5A0` | ImGui draw-list cmd dispatch |
| 29 | `0x1804910B8` | ImGui::ColorPicker impl |
| 30 | `0x1800FC6F0` | ImGui draw-list image cmd |
| 31 | `0x180491178` | ImGui::DragFloat / SliderFloat |
| 32 | `0x18010CDB0` | ImGui input-text filter (hex) |
| 33 | `0x1803D4FB9` | small helper / thunk |
| 34 | `0x1803D4FB3` | small helper |
| 35 | `0x18010CA60` | ImGui input-text filter (dec) |
| 36 | `0x18010C940` | ImGui input-text filter (alnum) |
| 37 | `0x18010C8A0` | ImGui input-text filter (default) |

- **Slots [38..82]** — MSVC `std::regex_traits<char>::_Posix_*` character-class table (15 triples). Fingerprints MSVC toolset 14.4x (VS2022 17.11+):

| class | flags | count |
|---|---|---|
| alnum | `0x00000107` | 5 |
| alpha | `0x00000103` | 5 |
| blank | `0x00000048` | 5 |
| cntrl | `0x00000020` | 5 |
| d | `0x00000004` | 1 |
| digit | `0x00000004` | 5 |
| graph | `0x00000117` | 5 |
| lower | `0x00000002` | 5 |
| print | `0x000001D7` | 5 |
| punct | `0x00000010` | 5 |
| space | `0x00000048` | 5 |
| s | `0x00000048` | 1 |
| upper | `0x00000001` | 5 |
| w | `0x0000FFFF` | 1 (all word mask) |
| xdigit | `0x00000080` | 6 |

- **Slots [86..141]** — STL regex handler + Luau-API-glue VAs. ~25 pointer VAs around `0x180490... / 0x1800FC... / 0x180113... / 0x180118...` — `std::regex` init + Luau-console bridges. Slot [141] = `0x1800FC570` adjacency to the Luau global-table hub per F23.

- **Slots [100..109]** — 80 bytes of `0x01` ascending (regex `_Char_class_mask[]`).

- **Slots [136..139]** — regex metacharacter sets:

```
[136] 3F 2B 2A 2E 5E 24 29 28 → "?+*.^$)("
[137] 2C 7D 7B 2D 5C 7C 5D 5B → ",}{-\|]["
[138] 00 08 0D 0A 21 3D 3A    → "\0\b\r\n!=:"
[139] 00 00 00 00 00 00 0A 0D → "\n\r"
```

Full ECMA-262 regex syntax-char set.

- **Slots [142..260]** — STL exception + C++ reserved-word + Luau-keyword vocab (inline packed strings): `"bad cast"`, `"and"`, `"break"`, `"class"`, `"const"`, `"continue"`, `"default"`, `"else"`, `"export"`, `"extern"`, `"for"`, `"if"`, `"not"`, `"or"`, `"private"`, `"public"`, `"return"`, `"while"`, `"remove"`, `"string"`, `"vector"`, `"//"`, `"C++"`, `"in"`, `"all"`, `"ALL"`, `"FETCH"`, `"READ"`, `"IN"`, `"SELECT"`, `"TOP"`, `"DEFAULT"`, `"USER"`, `"UID"` + STL vector/unordered_map guards `"vector too long"`, `"invalid vector subscript"`, `"unordered_map/set too long"`, `"invalid hash bucket count"`. UTF-16 wide duplicates of every POSIX class present.

**Region 4 — `0x18047F880..0x180480000` (IXWebSocket + mbedTLS + WebSocket close reasons)**. Inline packed strings (see net/ subject doc for the full HTTP/TLS surface).

### 4.6 F65 "271-entry pointer table" count was imprecise (F196 §"Why F65's count was imprecise")

F65 counted every unique XOR-C4-decoded VA in Region 3 as a "pointer-table entry". >200 of those are packed ASCII bytes misinterpreted as 8-byte LE qwords that happen to fall inside the `.rdata` VA range. Honest total of **pointer-shaped slots** resolving to real VAs ≈ **83 string VAs + 35 handler VAs = 118 real pointers**. Rest is packed data.

Honest breakdown:

| kind | slots | count |
|---|---|---|
| color format string ptrs | [0..21] | 22 |
| float pow10 constants | [22..26] | 5 (qwords) |
| ImGui widget handler VAs | [27..37] | 11 |
| regex POSIX class triples | [38..82] | 15 triples (45 slots) |
| ZERO delimiter | [83..85] | 3 |
| regex init handler VAs | [86..93] | 8 |
| ZERO delimiter | [94..99] | 6 |
| ctype mask bytes | [100..109] | 80 bytes |
| ZERO delimiter | [110..125] | 16 |
| STL regex handler VAs | [126..141] | 16 |
| inline STL + Luau + HTTP + WS + TLS strings | [142..511] | ≈100 literals |

## 5. The `Drawing` sUNC primitive — F124 vs F206 reconciliation

### 5.1 F124's falsified-as-stated verdict

F124's headline "Potassium ships NO Drawing / ESP primitive in runtime.dll" is **falsified by F206**:
- F124 scanned plain ASCII + XOR-C4 + FNV-1a → 0 hits for `Drawing`/`Drawing.new`/`Line`/`Circle`/`Text`/etc.
- F124 did NOT scan **Caesar+5**, the encoding MSVC `/GR` applies to RTTI `.?AV...` name strings per F189-F192 methodology.
- F124's "zero drawing IAT imports" finding stays **correct and important**: zero GDI/BitBlt/D2D/Skia/DWrite/OpenGL. **Rendering is NOT CPU-side.**

Correct read: Potassium ships the sUNC Drawing primitive **in-process** with **GPU-side rendering** via D3D11 to a layered overlay window. CPU-side draw-API surface F124 looked for doesn't exist because the renderer is GPU-accelerated.

### 5.2 11+ RTTI TypeDescriptor records — all Caesar+5-encoded

(F206 §1.) MSVC `TypeDescriptor` = `{ type_info_vftable*; void* spare; char name[]; }`. All 11 share `type_info_vftable` pointer `0x180435B78` at offset 0x00 → genuine MSVC `type_info` instances.

| class | TD struct base VA | name VA | ciphertext | plaintext |
|---|---|---|---|---|
| BaseType@DrawingAPI | `0x1804E8D78` | `0x1804E8D88` | `GfxjYduj@IwfbnslFUN` | `BaseType@DrawingAPI` |
| QuadType@DrawingAPI | `0x1804E8DA8` | `0x1804E8DB8` | `VzfiYduj@IwfbnslFUN` | `QuadType@DrawingAPI` |
| TriangleType@DrawingAPI | `0x1804E8DD8` | `0x1804E8DE8` | `YwnfslqjYduj@IwfbnslFUN` | `TriangleType@DrawingAPI` |
| CircleType@DrawingAPI | `0x1804E8E08` | `0x1804E8E18` | `HnwhqjYduj@IwfbnslFUN` | `CircleType@DrawingAPI` |
| SquareType@DrawingAPI | `0x1804E8E38` | `0x1804E8E48` | `XvzfwjYduj@IwfbnslFUN` | `SquareType@DrawingAPI` |
| FontType@DrawingAPI | `0x1804E8E68` | `0x1804E8E78` | `KtsyYduj@IwfbnslFUN` | `FontType@DrawingAPI` |
| LineType@DrawingAPI | `0x1804E8E98` | `0x1804E8EA8` | `QnsjYduj@IwfbnslFUN` | `LineType@DrawingAPI` |
| TextType@DrawingAPI | `0x1804E8EC8` | `0x1804E8ED8` | `YjcyYduj@IwfbnslFUN` | `TextType@DrawingAPI` |
| ShaderType@DrawingAPI | `0x1804E8EF8` | `0x1804E8F08` | `XmfijwYduj@IwfbnslFUN` | `ShaderType@DrawingAPI` |
| ImageType@DrawingAPI | `0x1804E8F28` | `0x1804E8F38` | `NrfljYduj@IwfbnslFUN` | `ImageType@DrawingAPI` |
| LineType@ImmediateDrawingAPI | `0x1804E8F58` | `0x1804E8F68` | `QnsjYduj@NrrjinfyjIwfbnslFUN` | `LineType@ImmediateDrawingAPI` |

Bonus: F191 carries 6 more `*@ImmediateDrawingAPI` classes (Rectangle/Base/Quad/Text/Triangle/Circle @ VAs `0x1804E8F58..0x1804E90B8`). F198 counted 11 = 10 standard DrawingAPI + LineType@ImmediateDrawingAPI. Full ImmediateDrawingAPI set = 7 classes. **Total DrawingAPI family = 17 Caesar-named RTTI records.**

### 5.3 CompleteObjectLocator (COL) table — 10 vtable owners

(F206 §2.) Each DrawingAPI concrete class has ONE valid `__RTTICompleteObjectLocator` in `.rdata`, XOR-0xC4 encoded. Decoded header: `sig=1 (64-bit), offset=0, cdOffset=0, pTypeDescriptor, pClassDescriptor, pSelf` — all three RVA fields self-consistent (`pSelf == COL_VA`).

| class | COL VA | COL file off | TD_RVA | CHD_RVA |
|---|---|---|---|---|
| QuadType | `0x18049E868` | `0x49DA68` | `0x4E8DA8` | `0x49EA18` |
| TriangleType | `0x18049E950` | `0x49DB50` | `0x4E8DD8` | `0x49E9D0` |
| CircleType | `0x18049EAC0` | `0x49DCC0` | `0x4E8E08` | `0x49EA30` |
| SquareType | `0x18049E9A8` | `0x49DBA8` | `0x4E8E38` | `0x49ECA0` |
| FontType | `0x18049EA58` | `0x49DC58` | `0x4E8E68` | `0x49E978` |
| LineType | `0x18049E800` | `0x49DA00` | `0x4E8E98` | `0x49E850` |
| TextType | `0x18049EBA8` | `0x49DDA8` | `0x4E8EC8` | `0x49EC60` |
| ShaderType | `0x18049E8C0` | `0x49DAC0` | `0x4E8EF8` | `0x49EC20` |
| ImageType | `0x18049EA80` | `0x49DC80` | `0x4E8F28` | `0x49ECB8` |
| LineType@Immediate | `0x18049EDA0` | `0x49DFA0` | `0x4E8F58` | `0x49EF90` |

**`BaseType@DrawingAPI` has no COL** → abstract/interface base with no direct instances. Only a `BaseClassDescriptor` reference in the hierarchy. All concrete types inherit from it.

### 5.4 Vtables — 1 slot each (virtual destructor only)

(F206 §3.) Vtables live in packed `.rdata` region `0x180488D58..0x180488E08`. Each vtable = (COL_ptr at -8) + 1 slot = virtual destructor. XOR-C4 encoded slot pointers.

| class | vtable VA | vtable file off | dtor VA (decoded) |
|---|---|---|---|
| CircleType | `0x180488D58` | `0x487F58` | `0x18025E560` |
| FontType | `0x180488D68` | `0x487F68` | `0x18025E520` |
| TextType | `0x180488D78` | `0x487F78` | `0x18025E590` |
| LineType | `0x180488D88` | `0x487F88` | `0x1801F9110` |
| ImageType | `0x180488D98` | `0x487F98` | `0x18025E560` (ICF-folded with Circle) |
| TriangleType | `0x180488DA8` | `0x487FA8` | `0x18025E5C0` |
| QuadType | `0x180488DB8` | `0x487FB8` | `0x18025E5F0` |
| SquareType | `0x180488DC8` | `0x487FC8` | `0x18025E560` (ICF-folded with Circle/Image) |
| ShaderType | `0x180488DD8` | `0x487FD8` | `0x18025E620` |
| LineType@Immediate | `0x180488E08` | `0x488008` | `0x180260610` |

Three dtors are COMDAT-folded (`0x18025E560` serves Circle, Image, Square) → POD-only classes (same `delete this` body bytes). Dtor @ `0x18025E560` is **33 bytes, 3 basic blocks** — trivial `operator delete + return` shape.

**No Draw / SetPosition / SetColor / SetThickness / SetVisible / Destroy virtual methods** on any class. sUNC method surface is exposed through Luau `__index`/`__newindex` metamethod closures — field-level read/write directly against the C struct, per-type dispatched by the type-tag at offset `+0x10`.

### 5.5 Factory — single `Drawing.new` at FUN_18025D750

(F206 §4.) All 9 DrawingAPI vtable-install sites fall inside one procedure: `FUN_18025D750` @ `.text 0x18025D750..0x18025E517` (**3528 bytes**, Ghidra auto-named). This is the `Drawing.new` Luau C-closure.

Shape:

1. Entry = Luau C-function: `lua_State* param_1`.
2. Type-arg: `uVar4 = FUN_1801929e0(param_1, 1, 0)` → `luaL_checklstring(L, 1, &len)`.
3. String ctor: `FUN_180094c60(&local_78, uVar4, len)` (nlohmann/STL string).
4. Linear `if (str == literal)` chain against 9 class-name immediates (`FUN_1803D81B8` strlen + `FUN_1803D76B2` memcmp wrapper):

| order | literal | ascii | mapped class → vtable |
|---|---|---|---|
| 1 | `0x746E6F46` | `"Font"` | FontType → `0x180488D68` |
| 2 | `0x656E694C` | `"Line"` | LineType → `0x180488D88` |
| 3 | `0x656C63726943` | `"Circle"` | CircleType → `0x180488D58` |
| 4 | `0x657261757153` | `"Square"` | SquareType → `0x180488DC8` |
| 5 | `0x74786554` | `"Text"` | TextType → `0x180488D78` |
| 6 | `0x656C676E61697254` | `"Triangle"` | TriangleType → `0x180488DA8` |
| 7 | `0x64617551` | `"Quad"` | QuadType → `0x180488DB8` |
| 8 | `0x6567616D49` | `"Image"` | ImageType → `0x180488D98` |
| 9 | `0x726564616853` | `"Shader"` | ShaderType → `0x180488DD8` |

5. On match: `puVar7 = FUN_1803D6440(size)` (operator new wrapper) → zero-fill → install vtable at `+0x00` → set type-tag at `+0x10` → fill class-specific defaults.
6. On exit: pushes result name "DrawingFont"/"DrawingLine"/etc. as Luau return via `FUN_180193970(param_1, 0xFFFFD8F0, &name)` + `FUN_180194360(param_1, 0xFFFFFFFE)` + `FUN_1802AF5F0(uVar4, puVar7)` (full-userdata push with metatable).
7. On miss: fallthrough `FUN_180192D20(param_1)` (likely `luaL_error("invalid type")`).
8. Non-string arg1: `FUN_180196690(param_1, 1, 5)` NoReturn (Luau type-error).

### 5.6 Per-class field layout (F206 §5)

Common header:

```
+0x00  __vfptr               ; vtable pointer (dtor-only vtable)
+0x08  uint16_t flags         ; 0x0100 default
+0x0A  uint8_t  Visible       ; = 1 default
+0x0B..0x0C                   ; 0
+0x0C  uint32_t ZIndex        ; 1 default
+0x10  uint32_t type_tag      ; discriminator 0..8
+0x18..                       ; class-specific fields
```

| class | alloc size | type_tag | notable defaults |
|---|---|---|---|
| FontType | `0x40` (64 B) | 0 | fields `+0x18..+0x38` zero |
| LineType | `0x40` (64 B) | 1 | `+0x34=0x3F800000` (1.0f), `+0x38=0x3F800000`, `+0x3C=0x3F800000` → Color RGB 1.0 |
| CircleType | `0x48` (72 B) | 2 | `+0x2C=+0x34=+0x3C=0x3F800000`, `+0x40=0xFA` (NumSides=250) |
| SquareType | `0x48` (72 B) | 3 | `+0x34=+0x38=+0x40=0x3F800000` |
| TextType | `0x158` (344 B) | 4 | 256-B embedded string buffer at `+0x18` (`FUN_1803D76C4(puVar7+3, 0, 0x100)`); `+0x130=0x3F800000`; `+0x14C=0x3F800000`; `+0x148=0x41800000` (16.0f font size); `+0x154=0x41800000` (16.0f outline?) |
| TriangleType | `0x50` (80 B) | 5 | `+0x3C=+0x40=+0x48=0x3F800000` |
| QuadType | `0x58` (88 B) | 6 | `+0x44=+0x48=+0x50=0x3F800000` |
| ImageType | `0x48` (72 B) | 7 | `+0x28=+0x2C=+0x30=+0x34=+0x40=0x3F800000` (Color+Size 1.0) |
| ShaderType | `0xB8` (184 B) | 8 | 2× embedded `std::string` at `+0x18` and `+0x38` (`FUN_180094C60(..., &DAT_1804362D8, 0)`); `+0x60` carries pointer from global `DAT_1804EDA80+0x2008` (**live D3D11 device/context or ShaderResourceView slot**) |

All classes: `Visible=1` at `+0x0B`, `ZIndex=1`, `flags=0x0100` default.

**ShaderType's global reference `DAT_1804EDA80+0x2008`** = strongest in-process-GPU tell: the shader class binds to a live runtime D3D11 context slot, confirming GPU-side render.

### 5.7 ImmediateDrawingAPI builder (bonus)

ImmediateDrawingAPI uses a builder pattern. Classes exist but `FUN_18025D750` does NOT construct them — separate factory expected per F196 ImGui backend (immediate-mode semantics match ImGui's `DrawList::AddLine` etc.). Deferred.

### 5.8 Reconciled picture

| layer | present? | evidence |
|---|---|---|
| sUNC `Drawing.new` factory | **YES** | `FUN_18025D750` 3528B (F206 §4) |
| 9 concrete class types | **YES** | 9 vtables at `0x180488D58..0x180488DD8` (F206 §3) |
| virtual Draw methods | NO | 1 vtable slot per class = dtor only (F206 §3) |
| field-level metamethod dispatch | PROBABLE | type-tag at `+0x10`, F160 lambda bridges present |
| CPU-side draw imports | **NO** | zero BitBlt/TextOut/D2D/Skia (F124) |
| GPU-side D3D11 path | **PROBABLE** | ShaderType holds global `DAT_1804EDA80+0x2008`; F88 layered overlay window |
| ImGui as render backend | **PROBABLE** | ProggyClean + ColorEdit table + widget handler VAs + D3DCompile |
| External (Tauri) render | **NO** | F174 confirmed Potassium.exe Tauri has no cross-process pixel pump |

## 6. Screen-capture evasion — NEGATIVE in Potassium.dll (F58, F183)

Zero static evidence of screen-capture-exclusion APIs at rest (plain + XOR-C4 single-key):

| API / string | plain | XOR-C4 |
|---|---|---|
| `SetWindowDisplayAffinity` | 0 | 0 |
| `GetWindowDisplayAffinity` | 0 | 0 |
| `DwmSetWindowAttribute` | 0 | 0 |
| `DwmGetWindowAttribute` | 0 | 0 |
| `MagInitialize` | 0 | 0 |
| `MagSetWindowFilterList` | 0 | 0 |
| `MagSetImageScalingCallback` | 0 | 0 |
| `WDA_EXCLUDEFROMCAPTURE` literal | 0 | 0 |
| `DWMWA_CLOAK` literal | 0 | 0 |
| DLL `dwmapi.dll` | 0 | 0 |
| DLL `magnification.dll` | 0 | 0 |
| `DisplayAff` short | 0 | 0 |
| `EXCLUDEFROMCAPTURE` short | 0 | 0 |

Coverage: Headers + `.text` + `.rdata` + `.data` + `.pdata` + `.rsrc` + `.reloc` + `tdb` = 5,375,288 bytes. Evidence IDs: `ev_b1594720...`, `ev_1f6d1f41...`, `ev_e888fac0...`, `ev_a27b5d90...`, `ev_304b09b6...`, `ev_bd48157b...`.

**Not covered by this scan**: dynamic FNV-1a resolution via per-call-site seed (F15/F11 confirmed path). Default-seed FNV-1a-32 of `SetWindowDisplayAffinity` = `0x9FDB68A3`; not searched in F58 scope. Encrypted blob at file offset `0x470000` (F09 flagged) is Region 1 stb_compress ImGui font per F196 — no hash table for `user32!*` inside it. Potassium's launcher (external Potassium.exe) is a separate target — see external-tauri-launcher.md.

Confirmation that 0x11 literals ≠ WDA: `mov ecx, 0x11` (`B9 11 00 00 00`) has 104 hits in `.text` (generic enum constants); `mov edx, 0x11` (`BA 11 00 00 00`) has 3 hits (would be 2nd arg to WDA but no call target to resolve).

## 7. Image decoding — stb_image.h bundled, NOT libpng (F82)

**libpng is NOT statically linked.** F07's "libpng statically linked" line was wrong. The real decoder is **stb_image.h** (single-header multi-format: PNG + JPG + BMP + PSD + TGA + GIF + HDR + PIC + PNM). Byte-cited via the full stb_image error-string dictionary XOR-C4 encoded at file offset `0x00488500–0x00488B00`.

### 7.1 libpng indicators: 0 hits across all encodings

| Needle | Encoding | Hits |
|---|---|---|
| `libpng` | plain | 0 |
| `libpng` | XOR-C4 | 0 |
| `libpng-` | plain + XOR-C4 | 0 |
| `libpng version` / `PNG library` | XOR-C4 | 0 |
| `png_create_*`/`png_read_*`/`png_write_*`/`png_set_*`/`png_get_*`/`png_destroy_*` | plain + XOR-C4 | 0 |
| FNV-1a-32 of 21 libpng API names | 4-byte LE | 0 each |
| PNG file sig `89 50 4E 47 0D 0A 1A 0A` | plain | 0 (no embedded PNG assets) |

Zero FNV-1a-32 across all 21 libpng API-name hashes is decisive. If libpng were linked by name we'd see at least `png_get_libpng_ver` / `png_create_read_struct`.

### 7.2 PNG chunk magic hits that initially looked like libpng (F82 §2.2)

| Chunk | plain | XOR-C4 |
|---|---|---|
| IHDR | 0 | 3 @ `0x004886A1`, `0x004886AC`, `0x00488832` |
| IDAT | 0 | 3 @ `0x004887D3`, `0x00488853`, `0x00488898` |
| IEND | 0 | 0 |
| PLTE | 0 | 3 @ `0x00488840`, `0x00488864`, `0x00488893` |
| tRNS | 0 | 4 @ `0x00488848`, `0x00488858`, `0x00488874`, `0x00488880` |

All 13 hits cluster inside a single ~1KB window `0x004886A0–0x00488890`. **Not** a chunk-handler jump table (entries would be regularly spaced in 8/16/32-B strides with pointer pairs) — it's error-string text where chunk names appear as substrings.

### 7.3 stb_image.h decode of 0x00488500–0x00488B00 (F82 §2.3)

```
0x00488500  uff.....bad SOS.bad SOF len.....only 8-bit......no header height........expected
0x00488550   marker.bad DRI len.....bad DQT type....bad DQT table...bad DHT header..bad COM
0x004885A0  len.....bad APP len.....unknown marker..bad DNL len.....bad DNL height..bad size
0x004885F0  s.......bad codelengths.output buffer limit.....unexpected end..bad dist........
0x00488640  0 width.too large.......bad component count.bad H...bad V...bad TQ..no SOI..no S
0x00488690  OF......multiple IHDR...bad IHDR len....1/2/4/8/16-bit only.....bad ctype.......
0x004886E0  bad comp method.bad filter method.......bad interlace method....0-pixel image...
0x00488730  zlib corrupt....read past buffer........bad zlib header.no preset dict..bad comp
0x00488780  ression.bad png sig.....not enough pixels.......invalid filter..outofdata.......
0x004887D0  no IDAT.bad bits_per_channel....not BMP.bad BMP.unknown BMP.....BMP RLE.BMP JPEG
0x00488820  /PNG....first not IHDR..invalid PLTE....tRNS after IDAT.tRNS before PLTE........
0x00488870  bad tRNS len....tRNS with alpha.no PLTE.IDAT size limit.wrong version...wrong ch
0x004888C0  annel count.....unsupported bit depth...wrong color format......corrupt.S..4....
0x00488910  PICT....bad file........bad header......bad offset......invalid.bad bpp.bad mask
0x00488960  s.......bad format......bad palette.....not PSD.#?RGBE..#?RADIANCE..#?RGBE......
0x004889B0  not HDR.FORMAT=32-bit_rle_rgbe..unsupported format..-Y .unsupported data layout.
0x00488A00  not GIF.no clear code...too many codes..illegal code in raster..bad Image Descri
0x00488A50  ptor....missing color table.....unknown code....#?RADIANCE..+X .invalid decoded
0x00488AA0  scanline length.bad PNM.integer parse overflow..invalid width...max value > 6553
0x00488AF0  5...............
```

1:1 match to stb_image.h public-domain single-header image loader by Sean Barrett (github.com/nothings/stb). Specific markers:

- **JPEG family**: `bad SOS`, `bad SOF len`, `bad DRI len`, `bad DQT type/table`, `bad DHT header`, `bad COM len`, `bad APP len`, `unknown marker`, `bad DNL len`, `no SOI`, `no SOF`
- **PNG family** (stb_image's PNG parser, not libpng): `multiple IHDR`, `bad IHDR len`, `1/2/4/8/16-bit only`, `bad ctype`, `bad comp method`, `bad filter method`, `bad interlace method`, `0-pixel image`, `bad png sig`, `no IDAT`, `first not IHDR`, `invalid PLTE`, `tRNS after IDAT`, `tRNS before PLTE`, `bad tRNS len`, `tRNS with alpha`, `no PLTE`, `IDAT size limit`, `invalid filter`
- **BMP**: `not BMP`, `bad BMP`, `unknown BMP`, `BMP RLE`, `BMP JPEG/PNG`
- **PSD**: `wrong version`, `wrong channel count`, `unsupported bit depth`, `wrong color format`, `not PSD`
- **Radiance HDR**: `#?RGBE`, `#?RADIANCE`, `FORMAT=32-bit_rle_rgbe`, `-Y `, `+X `, `not HDR`
- **GIF**: `not GIF`, `no clear code`, `too many codes`, `illegal code in raster`, `bad Image Descriptor`, `missing color table`, `unknown code`
- **PNM**: `bad PNM`, `integer parse overflow`, `invalid width`, `max value > 65535`
- **Zlib** (stb_image's inflate): `zlib corrupt`, `read past buffer`, `bad zlib header`, `no preset dict`, `bad codelengths`, `output buffer limit`, `unexpected end`, `bad dist`, `bad compression`
- **PIC**: `PICT`, `bad file`, `bad header`, `bad offset`, `bad bpp`, `bad masks`

Every string grep-able as a direct literal in current stb_image.h. None in libpng's source tree.

### 7.4 Copyright string count (F82 §2.4)

XOR-C4 `Copyright` substring: 2 hits at file offsets `0x431FDF`, `0x454E07`. Neither is libpng (libpng's banner reads "libpng version X.Y.Z - YYYY-MM-DD, Copyright (c) ..."; `libpng` prefix absent everywhere). The two copyrights are almost certainly mbedTLS + one other OSS library; out of F82 scope.

## 8. The missing-D3D11 contradiction — hash-indirect resolution

(F57 + F181 §7 + F182 §3.)

Scanned plain ASCII AND XOR-0xC4 AND FNV-1a-32 AND FNV-1a-64 for every D3D11/DXGI binding name:

```
d3d11.dll   D3D11.dll   dxgi.dll   DXGI.dll
D3D11CreateDevice   D3D11CreateDeviceAndSwapChain   D3D10CreateDevice
CreateDXGIFactory   CreateDXGIFactory1   CreateDXGIFactory2
IDXGIFactory   IDXGISwapChain   IDXGIAdapter   Direct3D11   Direct3D
ID3D11Device   ID3D11DeviceContext
DXGI_SWAP_CHAIN   DXGI_FORMAT   SwapChain   SwapEffect   D3DX11
Present   IDXGISwapChain::Present   ResizeBuffers
opengl32   vulkan   wglCreateContext
```

All zero (plain + XOR-C4 + FNV-1a-32 + FNV-1a-64). Default-seed FNV-1a-32 of 13 D3D11/DXGI names (all 0 hits):

```
D3D11CreateDevice               fnv32=0x46d17428
D3D11CreateDeviceAndSwapChain   fnv32=0x588415ef
D3DCompile                      fnv32=0xbb319fa9
CreateDXGIFactory               fnv32=0xde359851
CreateDXGIFactory1              fnv32=0x2e5edf20
CreateDXGIFactory2              fnv32=0x315ee3d9
Present                         fnv32=0xd160028c
ResizeBuffers                   fnv32=0x24a8c9cc
DXGI.dll                        fnv32=0x67427f6b
d3d11.dll                       fnv32=0x43e9c238
D3D11.dll                       fnv32=0xe87dccb8
dxgi.dll                        fnv32=0xd87fcaab
IDXGISwapChain                  fnv32=0x9ea3139c
```

Same list FNV-1a-64 + XOR-C4 variants: 0 hits.

But `D3DCompile` IS imported AND `IMM32.dll` + layered-window APIs are in. Resolutions:

1. **Hashed resolver with per-call-site seed** (most likely). F11 established per-call-site FNV seeds. A `d3d11.dll` / `D3D11CreateDevice` resolve would never show on a default-seed scan.
2. **Delay-load with DLL name string XOR'd by a different key**. F193 killed one stack-string XOR-C4 hypothesis; another key still unidentified.
3. **Pre-compiled shader blob + static d3dcompiler.lib stub**. `D3DCompile` could be linked but never actually called at runtime, pipeline built from pre-compiled FXC blob. Still needs a D3D11 device from somewhere.

**Highest confidence: option 1.** Not scanned: xxHash32/64 of D3D11 names (F15 confirmed xxHash resolver also exists).

## 9. Zero `Present` hook on the host (F182 §8)

Plain + XOR-C4 zero for `Present`, `IDXGISwapChain::Present`, `kiero`, `MinHook`, `detour`, `Detour`. Zero host-module-hook markers (`RobloxPlayerBeta`, `GameShell`, `IDirect3DDevice9`). Own WNDCLASS/HWND imports (F88). No `UpdateLayeredWindow` (F124 §5.2).

**Verdict: Potassium creates its own topmost layered HWND and renders to it independently, at its own frame cadence.** No host Present hook. No kiero-style vtable hook. No MinHook/Detours trampoline scaffolding.

Practical consequences for the Phase-C clone:
- Overlay posture independent of Roblox's render pipeline.
- No need to defeat Hyperion's vtable-hook detectors on Roblox's `IDXGISwapChain`.
- Survives host renderer swap (D3D11 → D3D12 → Vulkan).
- Trade-off: every drawn pixel on OUR topmost HWND, visible to screen-capture detection. **Capture evasion is in `corvus_external/`, NOT in the DLL** (F58, F183).

## 10. WndProc body — unresolved at byte level (F125 §5)

WndProc body VA could not be resolved: the IAT slot for `RegisterClassExW` is read through an XOR-C4 resolver trampoline, not a direct `call [slot]`, so standard xrefs return nothing. `xrefs address=0x1804da258` timed out at 1800s.

Follow-up queue:
1. **WndProc body VA**. Fix: byte-pattern search for `48 89 5C 24 08 48 89 74 24 10 48 89 7C 24 18` in `.text` + filter by DefWindowProcW tailcall shape. Haiku RE fork.
2. **Class name + window title strings**. "Potassium" literal confirmed absent (`search_strings pattern=Potassium` → 0). Likely XOR-C4'd random 16-byte class name in `.data` near WndProc body.
3. **WM_PAINT / WM_INPUT / WM_HOTKEY handlers**. Downstream of §1.
4. **WNDCLASSEXW struct instance in `.data`**. `cbSize = 0x50` pattern search `search_bytes pattern="50 00 00 00"` in `.data` range `0x1804de000-0x1804f90e7`. Did not run.

## 11. F9 print verdict for CorvusExec (F125 §4)

**Question**: does CorvusExec need an own window to print to F9 Developer Console?

**Answer: NO.** F9 Developer Console is Roblox's own HWND, not Potassium's. The USER32 cluster is for Potassium's OWN overlay UI (hotkey editor, script runner, settings), not for pushing text to F9.

Evidence chain:
1. `RE/2026-11-24-potassium-f9-print-bridge.md` — Potassium's F9 print = host `print` C-function invoked on captured L via `cb.preresume` at `gS+0x6F8`, not via own HWND.
2. F125's USER32 cluster = message-loop + hotkey + raw-input + clipboard = overlay GUI signature, not text-output channel.
3. `Plans/2026-11-29-potassium-copy-pivot.md` Phase E: `lua_pushfstring(L, "hello from CorvusExec")` dispatched via `pcall(print, msg)` — matches Potassium print mechanism. Zero HWND dependency.

Posture implication for Phase C (minimal runtime skeleton):
- **F9 print alone**: no USER32 imports needed. Zero HWND. Zero WndProc. DllMain shell + cb.preresume install + `pcall(print,...)` sufficient.
- **Overlay UI parity (Phase F or later)**: requires the full 36/46/51-API cluster. Separate design cycle. NOT a Phase C blocker.

**Posture-visibility note for YARA** (MEMORY #20): importing USER32 window APIs is NOT a YARA trigger — thousands of legitimate modules do it. Scan trigger is `.text` byte signatures + empty `GetModuleFileNameA(AllocationBase)`. USER32 presence neutral. The scope-cost call (don't add 36 APIs for no F9 benefit), not an invisibility one.

## 12. WebView2 — ZERO references in Potassium.dll (F87)

All searches covered every initialized segment (Headers + `.text` + `.rdata` + `.data` + `.pdata` + `.rsrc` + `.reloc` + `tdb` = 5,375,288 bytes).

| Query | Encoding | Hex | Hits | Evidence |
|---|---|---|---|---|
| `WebView2` | ASCII plain | — | 0 | `ev_fbd93505…` |
| `msedgewebview2` | ASCII plain | — | 0 | `ev_b3f70998…` |
| `CoreWebView2` | ASCII plain | — | 0 | — |
| `Microsoft.Web` | ASCII plain | — | 0 | — |
| `WebView2` | XOR-0xC4 | `93 A1 A6 92 AD A1 B3 F6` | 0 | `ev_b3d9c550…` |
| `CoreWebView2` | XOR-0xC4 | `87 AB B6 A1 93 A1 A6 92 AD A1 B3 F6` | 0 | `ev_e8deb887…` |
| `WebView` substring | XOR-0xC4 | `93 A1 A6 92 AD A1 B3` | 0 | `ev_0a7e94de…` |
| `WebView2` | UTF-16LE plain | `57 00 65 00 62 00 56 00 69 00 65 00 77 00 32 00` | 0 | `ev_209dad34…` |
| `msedge` substring | XOR-0xC4 | `A9 B7 A1 A0 A3 A1` | 0 | `ev_9a17ae34…` |

Volcano's WebView2 sideload vector does NOT apply here. Potassium's UI (if any) inside the DLL is Dear ImGui over D3D11 — no browser engine. The **external launcher** Potassium.exe is a Tauri + WebView2 shell (see external-tauri-launcher.md).

## 13. Phase-C implications for CorvusExec `runtime.dll`

### 13.1 For minimal F9-print-only posture

- **No USER32 imports** (no overlay = no window needed).
- **No GDI32 imports**.
- **No D3DCompile / D3DCOMPILER_47 imports**.
- **No IMM32 imports**.
- Match Potassium's DllMain posture: ≤7 APIs (`_beginthreadex`, `getenv`, + 5 unknown — see `Plans/2026-11-29-potassium-copy-pivot.md` Phase B item 1).
- Window stack comes later as orthogonal feature when overlay UX enters scope.

### 13.2 For full Potassium posture match (overlay parity)

- **Overlay surface**: 51 USER32 APIs (F88 full list) identical to Potassium's.
- Window class registration + DefWindowProcW handler required — not optional.
- Layered window via `WS_EX_LAYERED` + `SetLayeredWindowAttributes` (alpha, not UpdateLayeredWindow).
- Subclass via `SetWindowLongPtrW` + `CallWindowProcW` + `GetPropA`/`SetPropA` → host-HWND tap.
- Raw input via `RegisterRawInputDevices`.
- `MessageBoxA` (not W) for UNC `messagebox`.
- XOR-C4 the USER32 name strings in the output `.rdata` hint/name table before shipping, or import via the same FNV-1a lazy-resolver pattern (`FUN_1801307b0`, prime `0x01000193`). Either path matches Potassium posture; hash-resolver path is leaner.

### 13.3 For the `Drawing` sUNC primitive

- **Ship a Drawing sUNC factory** — single Luau C-closure dispatching to 9 concrete types via type-arg strcmp. Potassium devotes 3.5 KB; porting = same shape.
- **Each type = POD struct + type-tag + non-virtual field accessors** — don't use virtual `Draw()`. Keep vtables to dtor-only to match Potassium's single-slot signature.
- **Render path = D3D11 (Phase-F work)** — layered window from `SetLayeredWindowAttributes` is the overlay. D3D11 swap-chain + ImGui backend fills the surface; per-frame iteration walks the active Drawing object list.
- **Don't import GDI drawing APIs** — Potassium has zero BitBlt/TextOut/Pen/Brush.
- **Metamethod surface, not virtual surface** — expose `SetPosition`/`SetColor`/`SetThickness`/`SetVisible`/`SetSize`/`SetFont` through `__index`/`__newindex` closures reading/writing struct fields. Matches Luau Drawing API convention (`line.From = Vector2.new(0,0)` not `line:SetFrom(...)`).

### 13.4 For image decoding

- **Do not link libpng** — Potassium doesn't. Phase-C posture-match forbids.
- **If image decoding needed**, single-header-include `stb_image.h` (public domain, zero deps, ~7500 lines, trivially XOR-C4-able with the rest of `.rdata`).
- **stb_image's PNG parser is a known attack surface**. If exposed via `loadimage`-style UNC, sandbox or cap decoded dimensions.

### 13.5 For screen-capture evasion

- **Do NOT set `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE=0x11)` on runtime's window.** Potassium doesn't; matching posture means leaving the Corvus overlay visible in screenshots.
- A user who wants capture evasion must do it in **`corvus_external/` (Tauri)**, not in `runtime.dll`.

### 13.6 For ImGui payload

- **Drop the blob entirely.** `corvus_external/` Tauri shell handles UI. runtime.dll must NOT ship ImGui font tables, `<regex>` metadata, IXWebSocket error vocabulary — all three signatures are in Hyperion's YARA diet.
- **No stb_compress primitive needed.** The ~59 KiB compressed region exists only for ImGui font rendering. Dead weight for internal runtime.
- **If UI must be in-process someday**, port the XOR-C4 wrapping: every `.rdata` string that would otherwise be grep-able (`"Content-Type"`, `"HTTP/1.1"`, `"Upgrade"`, cert-store names, PEM boundaries) must be XOR-0xC4-encoded and decoded lazily. Potassium runs a post-link pass that XOR-C4's all four regions.
- **Anti-grep DLL name trick** (`"intdll.dll"`/`"ernel32.dll"`) is portable Phase-C technique: flip one byte in each DLL name at rest, un-flip in the loader before `GetModuleHandle` / manual-map resolution.

### 13.7 For D3D11 import visibility

- **Don't import d3d11.dll / dxgi.dll statically** — Potassium doesn't. YARA invisibility breaks the moment the clone adds those imports.
- **Do keep `d3dcompiler_47.lib` link, exactly one import `D3DCompile`.** This is Potassium's single Direct3D-family footprint and the only piece visible at rest.
- **For GPU device binding**: hash-indirect via per-call-site FNV seeds (F15 established) or xxHash (F15 also established), matching Potassium's own path. Our loader.exe side should carry the resolver; runtime.dll stays clean.

## 14. Byte-cite index (quick lookup)

### 14.1 USER32 cluster (file off 0x4D9F00..0x4DA3B0)

| What | Raw | VA |
|---|---|---|
| USER32 cluster base | `0x4D9F00` | `0x1804daf00` |
| USER32 cluster end + "USER32.dll" marker | ~`0x4DA388` | ~`0x1804db188` |
| `RegisterClassExW` name slot | `0x4D9F92` | `0x1804daf92` |
| `CreateWindowExW` name slot | `0x4D9FCA` | `0x1804dafca` |
| `DefWindowProcW` name slot | `0x4DA088` | `0x1804db088` |
| `SetLayeredWindowAttributes` | `0x4DA0D0` | `0x1804daed0` |
| `ShowWindow` | `0x4D9F72` | `0x1804daf72` |
| `IAT slot RegisterClassExW` | — | `0x1804da258` |
| `OFT/ILT twin RegisterClassExW` | — | `0x1803eb810` |

### 14.2 ImGui fingerprints

| What | Raw | VA |
|---|---|---|
| `##Tooltip_Hidden` widget ID | `0x00435500` | `0x180436300` |
| `###` triple-hash override | `0x00435534` | `0x180436334` |
| `ProggyClean.ttf` name | `0x0047D9E8` | `0x18047E7E8` |
| `ProggyClean` (bare) 1st hit | `0x437DC5` | `0x180438BC5` |
| `Begin` ImGui assert fn name | `0x004DC77C` | `0x1804DD57C` |
| IMM32 DLL name XOR-C4 | `0x004DB8F4` | `0x1804DC6F4` |
| GDI32 DLL name XOR-C4 | `0x004DA3A4` | `0x1804DB1A4` |
| `D3DCompile` XOR-C4 | `0x004DB900` | `0x1804DC700` |
| `D3DCOMPILER_47.dll` XOR-C4 | `0x004DB90C` | `0x1804DC70C` |

### 14.3 64KB blob at 0x180470000

| Region | VA range | Role |
|---|---|---|
| 1 | `0x180470000..0x18047E7FF` | ~59 KiB stb_compress ProggyClean font |
| 2 | `0x18047E800..0x18047EFFF` | ~2 KiB XOR-C4 Win32 API/DLL name table |
| 3 | `0x18047F000..0x18047F878` | pointer+inline-string table (ColorEdit + pow10 + regex + handler VAs) |
| 4 | `0x18047F880..0x180480000` | ixwebsocket/mbedTLS/WebSocket close reasons |

### 14.4 Drawing sUNC primitive

| What | VA | File off |
|---|---|---|
| `Drawing.new` factory (`FUN_18025D750`) | `0x18025D750..0x18025E517` | — |
| vtables packed region | `0x180488D58..0x180488E08` | `0x487F58..0x488008` |
| TypeDescriptors Caesar+5 | `0x1804E8D78..0x1804E90B8` | — |
| CircleType dtor (ICF-shared) | `0x18025E560` (33 B, 3 BB) | — |
| LineType dtor | `0x1801F9110` | — |
| FontType dtor | `0x18025E520` | — |
| TextType dtor | `0x18025E590` | — |
| TriangleType dtor | `0x18025E5C0` | — |
| QuadType dtor | `0x18025E5F0` | — |
| ShaderType dtor | `0x18025E620` | — |
| LineType@Immediate dtor | `0x180260610` | — |
| `type_info_vftable` common | `0x180435B78` | — |
| ShaderType live D3D11 slot ref | `DAT_1804EDA80+0x2008` | — |

### 14.5 stb_image.h decoder

| What | Raw | VA |
|---|---|---|
| stb_image error dictionary start | `0x00488500` | ~`0x180489100` |
| stb_image error dictionary end | `0x00488B00` | ~`0x180489700` |
| First IHDR substring hit | `0x004886A1` | — |
| First IDAT substring hit | `0x004887D3` | — |

### 14.6 IMPORT dir

| What | RVA | File off |
|---|---|---|
| IMPORT data-dir | `0x4D982C` | `0x4D7E2C` |
| IMPORT size | `0x21C` (26 descriptors × 20B + terminator) | — |
| `.text` | VA=`0x180001000` | raw=`0x400`, size=`0x3E9E00` |
| `.rdata` | VA=`0x1803EB000`, VSize=`0x000F2748` | raw=`0x3EA200`, size=`0x000F2800` |
| `.data` | VA=`0x1804DE000`, VSize=`0x0001B0E8` | raw=`0x4DCA00`, size=`0x0000BA00` |
| `.pdata` | VA=`0x1804FA000`, VSize=`0x00020A84` | raw=`0x4E8400`, size=`0x00020C00` |
| `.rsrc` | VA=`0x18051B000`, VSize=`0x000000F8` | raw=`0x509000`, size=`0x200` (248 bytes — stripped) |
| `.reloc` | VA=`0x18051C000`, VSize=`0x00006338` | raw=`0x509200`, size=`0x6400` |

## 15. Falsification tests (so later forks can break claims cheaply)

(F181 §12, adapted.)

1. If any fork finds `d3d11.dll` as a plaintext or XOR-0xC4 or FNV-1a hashed-constant literal in Potassium.dll — §8 option (1) becomes wrong; backend is static-linked DX11.
2. If any fork finds an `IDXGISwapChain::Present` trampoline write in Potassium's `.text` — §9 wrong, rebuild as host-Present hook.
3. If the ImGui payload blob at VA `0x180470E00` decodes cleanly under a non-0xC4 XOR key to compressed-TTF-stb magic byte `0xB8` at offset 0 — §4.5 Region 1 option (c) confirmed, the blob IS the ProggyClean compressed font under the second key.
4. If `_beginthreadex` + overlay wndproc thread entry resolves to a single procedure with calls to `CreateWindowExW`, `D3DCompile`, and `GetDeviceCaps` in dominance order — the whole backend is single-threaded standalone overlay, matching F11 single-worker-thread DllMain pattern.
5. If the BaseType@DrawingAPI's RTTI `BaseClassDescriptor` references any abstract virtual method beyond the dtor — F206 §3 "dtor-only vtables" wrong; some Draw methods are virtual.

## 16. Evidence provenance + source map

Every raw offset, VA, hash, byte-sequence and string in this doc came from:

- `mcp__rea__open_binary` on `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll` (SHA256 `e3a3338…2233`) — session binary identity.
- `mcp__rea__read_bytes` at the cited VAs for cluster decode (F125 §2 base read @ `0x1804daf00 length=1024`, F196 blob @ VA `0x180470000` length 64 KiB).
- `mcp__rea__search_bytes` + `search_strings` for plain + XOR-C4 + FNV-1a-32/64 negative sweeps.
- `pefile.PE()` whole-file parse for IMPORT dir decode (F19, F57, F82, F181, F196).
- Raw Python XOR-C4 decode (`xd = bytes(b ^ 0xC4 for b in data)`) for F181 when REA timed out (1800s).
- Section layout from `pefile` for all section VAs + file offsets.

### 16.1 Source F-file map

| F-file | Scope | Section in this doc |
|---|---|---|
| F19 | Windows API call-site inventory | §2 full IAT inventory |
| F57 | D3D11/DXGI absence sweep | §8 missing-D3D11 |
| F58 | SetWindowDisplayAffinity scan | §6 screen-capture evasion NEGATIVE |
| F82 | libpng vs stb_image | §7 image decoding |
| F88 | window class / HWND surface | §1, §3 window creation |
| F124 | Drawing primitive original (falsified) | §1.7, §5.1, §13.3 |
| F125 | WndProc + window creation | §1.1, §1.8, §10, §11 |
| F181 | ImGui + render backend | §4 ImGui integration, §15 falsification tests |
| F182 | D3D11 Present hook check | §8, §9 |
| F183 | Screen-capture evasion check | §6 |
| F196 | 64KB blob pointer-table decode | §4.5, §4.6 |
| F206 | DrawingAPI 11-class reconciliation | §5 full |

All 12 F-files covered. INDEX.md archived under `_sources/`.
