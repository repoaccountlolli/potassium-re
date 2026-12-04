# F124 — Drawing / ESP primitive — STATUS: DONE

**Verdict:** Potassium ships **NO Drawing / ESP primitive** in its internal `runtime.dll`.

**Byte evidence:**
- 0 plain ASCII hits across 60+ drawing API names (BitBlt / PatBlt / TextOut* / DrawText* / CreatePen / CreateSolidBrush / SelectObject / CreateCompatibleDC / UpdateLayeredWindow / Rectangle / Ellipse / Polygon / Drawing / Drawing.new / isrenderobj / cleardrawcache / png_create / D2D1CreateFactory / IDWriteFactory / SkCanvas / FreeType / ...)
- 0 XOR-C4 hits for the same list
- 0/49 FNV-1a 32 hashes (plain LE + XOR-C4 LE) for drawing API names
- Full USER32+GDI32 IAT name table decoded at file off `0x4D9F80..0x4DA400`:
  - **USER32 = 46 APIs** — 100% input/clipboard/focus/monitor/window-shell. Zero drawing.
  - **GDI32 = 1 API — `GetDeviceCaps`** (DPI/BITSPIXEL query only)
  - Layered window = `SetLayeredWindowAttributes` only; **no** `UpdateLayeredWindow` → no per-pixel bitmap surface
- libpng chunk name constants (`IHDR`, `IDAT`) present 3× each in `.rdata` but 0 `png_*` API hashes resolved → libpng used for one bundled asset decode, not for Drawing primitives

**Window purpose:** input mediation (Raw Input + keybd_event/mouse_event + GetAsyncKeyState), clipboard (full set/get/empty/open/close), focus + Z-order (SetForegroundWindow/SetFocus/BringWindowToTop), monitor-aware geometry (EnumDisplayMonitors + GetMonitorInfoW + GetSystemMetrics). NOT a canvas.

**Corrects F64** sentence "Potassium has its own in-process native Win32 window (no separate GUI exe needed)" — window exists, but it is for input/clipboard mediation, not drawing. Any product-level ESP/Drawing overlay in CorvusExec should live in the EXTERNAL process, not the internal runtime, to match Potassium's YARA-invisible posture.

**Files:**
- `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F124-drawing-primitive.md`
- `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F124-drawing-primitive-STATUS.md`

**Fork F124 complete.**
