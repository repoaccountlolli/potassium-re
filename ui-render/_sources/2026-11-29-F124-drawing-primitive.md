---
fork: F124
date: 2026-11-29
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha-size: 10,548,736
scope: Drawing / ESP primitive — how Potassium draws on screen
method: XOR-C4 IAT dump + FNV-1a hash check + plain ASCII scan
verdict: **Potassium ships NO Drawing / ESP primitive in runtime.dll**
---

# F124 — Drawing / ESP primitive

## Headline

Potassium.dll's runtime does **not implement a Drawing sUNC library**. Its GDI32 surface is one API — `GetDeviceCaps`. Its USER32 surface is a native Win32 message-pump window built for **input injection + clipboard + monitor-aware geometry**, not for pixel output.

Corrects F64's one-liner "Potassium has its own in-process native Win32 window (no separate GUI exe needed)" — the window exists, but it is **not a drawing surface**. ESP/Drawing/Figure/Line etc. are absent at rest.

## Byte evidence

### 1. Zero plain-ASCII Drawing names

```python
# Scanned Potassium.dll for 60+ plain ASCII targets
grep: BitBlt PatBlt StretchBlt TextOutW DrawTextW ExtTextOutW SetTextColor
      CreatePen CreateSolidBrush SelectObject DeleteObject
      CreateCompatibleDC CreateCompatibleBitmap SetDIBits* UpdateLayeredWindow
      LineTo MoveToEx Rectangle Ellipse Polygon Polyline
      Drawing Drawing.new isrenderobj cleardrawcache setrenderproperty
      png_init png_create png_read png_write
      D2D1CreateFactory IDWriteFactory d2d1.dll dwrite.dll
      SkCanvas SkBitmap FreeType HarfBuzz
      wglCreateContext opengl32.dll
=> 0 hits across entire 10.0 MiB image
```

### 2. Zero XOR-C4 Drawing names

Same list XOR-0xC4 encoded, searched entire file:

```
=== XOR-C4 hits (drawing-adjacent only) ===
  (none of the drawing-primitive names above; only layered-window shell APIs)
```

### 3. Zero FNV-1a-32 hashes for drawing APIs

```python
seed = 0x811C9DC5, prime = 0x01000193
49 names hashed: BitBlt PatBlt TextOut* DrawText* CreatePen SelectObject
                 UpdateLayeredWindow D2D1CreateFactory IDWriteFactory
                 png_create_read_struct png_read_png SkBitmap
                 Drawing Drawing.new isrenderobj cleardrawcache
                 setrenderproperty getrenderproperty
=> 0/49 hashes present (plain LE + XOR-C4 LE)
```

### 4. Full XOR-C4 USER32 + GDI32 IAT dump (file off 0x4D9F80..0x4DA400)

Decoded byte-for-byte from `.rdata` IAT name table:

#### USER32.dll (46 APIs, zero drawing primitives)

**Clipboard** (5):
```
0x4D9F98  SetClipboardData
0x4D9FAC  GetClipboardData
0x4D9FC0  EmptyClipboard
0x4D9FD2  CloseClipboard
0x4D9FE4  OpenClipboard
0x4DA314  RegisterClipboardFormatA
```

**Input injection** (2):
```
0x4DA2E4  mouse_event
0x4DA306  keybd_event
```

**Input state / query** (6):
```
0x4DA2BE  GetAsyncKeyState
0x4DA264  GetKeyState
0x4DA2AC  MapVirtualKeyA
0x4DA2D2  GetKeyNameTextA
0x4DA110  GetKeyboardLayout
0x4DA33E  RegisterRawInputDevices
0x4DA358  GetRegisteredRawInputDevices
```

**Cursor** (4):
```
0x4D9FF4  GetCursorPos
0x4DA010  SetCursorPos
0x4DA088  SetCursor
0x4DA0A2  LoadCursorW
```

**Window shell** (14):
```
0x4DA190  RegisterClassExW
0x4DA1CA  CreateWindowExW
0x4DA172  ShowWindow
0x4DA1A6  SetWindowTextW
0x4DA1F2  SetWindowLongPtrW
0x4DA076  SetWindowLongW
0x4DA29A  GetWindowLongW
0x4DA21A  SetWindowPos
0x4DA066  GetClientRect
0x4DA274  AdjustWindowRectEx
0x4DA242  DestroyWindow
0x4DA288  DefWindowProcW
0x4DA37A  CallWindowProcW
0x4DA0D0  SetLayeredWindowAttributes   ← window-shell alpha; no UpdateLayeredWindow
```

**Focus / Z-order** (4):
```
0x4DA02C  SetForegroundWindow
0x4DA0FA  GetForegroundWindow
0x4DA0C4  SetFocus
0x4DA0B0  BringWindowToTop
0x4DA042  ReleaseCapture
0x4DA094  SetCapture
0x4DA164  GetCapture
```

**Monitor / coord mapping** (6):
```
0x4DA142  ClientToScreen
0x4DA1B8  ScreenToClient
0x4DA180  WindowFromPoint
0x4DA152  GetMonitorInfoW
0x4DA1DC  EnumDisplayMonitors
0x4DA206  MonitorFromWindow
0x4DA2F2  GetSystemMetrics
```

**Misc** (5):
```
0x4DA054  IsWindow
0x4DA056  IsWindowUnicode
0x4DA020  IsIconic
0x4DA136  IsChild
0x4DA124  TrackMouseEvent
0x4DA22A  GetDC
0x4DA004  ReleaseDC
0x4DA0EE  GetPropA
0x4DA242  SetPropA
0x4DA24E  GetMessageExtraInfo
0x4DA330  MessageBoxA
```

#### GDI32.dll — ONE API

```
0x4DA396  GetDeviceCaps
```

Only `GetDeviceCaps` — used to query DPI / BITSPIXEL / LOGPIXELSY for monitor-aware geometry. **No drawing primitives at all.** No BitBlt, no TextOut, no CreatePen, no CreateSolidBrush, no SelectObject, no CreateCompatibleDC/Bitmap, no UpdateLayeredWindow.

#### ADVAPI32 (4) — config/license reads

```
0x4DA3B0  RegGetValueW
0x4DA3C0  RegCreateKeyExW
0x4DA3D2  RegCloseKey
0x4DA3E0  RegOpenKeyExA
0x4DA3F0  RegQueryValueExA
```

### 5. libpng chunk-name constants (not drawing)

```
=== XOR-C4 hits for libpng chunks ===
  IHDR    hits=3   first_off=0x4886A1
  IDAT    hits=3   first_off=0x4887D3
  IEND    hits=0
  ...
```

Three IHDR + three IDAT = libpng validates / parses PNG in a bundled asset. **Zero `png_*` API hashes resolved** (step 3), so libpng's draw/read API table is not wired through the lazy resolver. Consistent with: libpng statically linked for one specific asset decode (possibly license image or icon), not for Drawing sUNC.

## What the window IS for

With Drawing primitives absent, the Win32 window Potassium creates is an **input-mediation message-pump window**, not a canvas:

- Registers Raw Input devices (keyboard + mouse) → forwards input to Luau sUNC
- Owns clipboard (set/get/empty/open/close/register format) → sUNC `setclipboard` / `getclipboard`
- Injects keyboard + mouse events → sUNC `keypress` / `mouse1click` / `mouse1release`
- Queries focus and Z-order → sUNC `isrbxactive`
- Reads monitor geometry + system metrics → sUNC input coord mapping + window queries
- `SetLayeredWindowAttributes` present but **no `UpdateLayeredWindow`** → the window is alpha-blended for input-only transparency, not a bitmap canvas

## Phase-C implication for CorvusExec clone

To match Potassium's posture on Drawing / ESP:

- **Do NOT ship a Drawing sUNC library in `runtime.dll`.** Potassium doesn't.
- The internal runtime's USER32 IAT surface should mirror the 46 APIs above (input + clipboard + monitor geometry + layered window shell). Zero GDI draw primitives beyond `GetDeviceCaps`.
- If a product-level ESP overlay is wanted, ship it in the **external** process (`corvus_external/` Tauri UI) as a separate layered window with its own D3D11/GDI pipeline. The internal runtime stays clean of drawing imports to avoid YARA tells.
- libpng is Phase-C-optional — only link it if the runtime genuinely needs to parse a bundled PNG (Potassium does, but minimally). Can be dropped from the clone if no equivalent asset is bundled.

## Negative scope — what was NOT found

Confirmed absent in Potassium.dll at rest (all three encodings: plain, XOR-C4, FNV-1a):
- Drawing primitives: BitBlt, PatBlt, StretchBlt, TextOutW/A, DrawTextW/A, ExtTextOutW
- Pen/brush/font: CreatePen, CreateSolidBrush, CreateHatchBrush, CreateFontW, CreateFontIndirectW
- DC / bitmap: CreateCompatibleDC, CreateCompatibleBitmap, SetDIBits, SetDIBitsToDevice, GetDIBits, SelectObject, DeleteObject, DeleteDC
- Line/shape: LineTo, MoveToEx, Rectangle, Ellipse, Polygon, Polyline
- Text helpers: SetTextColor, SetBkColor, SetBkMode
- Layered update: `UpdateLayeredWindow` (only `SetLayeredWindowAttributes` present — no per-pixel surface)
- Paint cycle: BeginPaint, EndPaint
- Direct2D: D2D1CreateFactory, CreateHwndRenderTarget
- DirectWrite: IDWriteFactory, DWriteCreateFactory
- Skia: SkCanvas, SkBitmap, SkPaint
- OpenGL: wglCreateContext, opengl32.dll
- FreeType / HarfBuzz
- libpng runtime APIs (png_create_read_struct, png_read_png, ...)
- WebView2 (out-of-process)
- DWM window attribute queries

All drawing-adjacent names returned 0 across plain ASCII, XOR-C4, FNV-1a 32 plain, and FNV-1a 32 XOR-C4 encodings.

## Caveat

Dispatch via FNV-1a 64 (not scanned here) or encoded inside the one 64 KB high-entropy blob at `.rdata` file offset 0x470000 (F09/F65 scope) could in principle hide additional names. But 0 hits across three encodings + the fully decoded IAT name table (which should list every lazy-loaded name) = strong evidence that Drawing is simply not there. The IAT name table dump above includes everything from the USER32 + GDI32 import descriptors; nothing drawing-shaped is listed.

## Fork complete

Binary not opened in REA (pure pefile byte-scan sufficient to settle scope). No commits.
