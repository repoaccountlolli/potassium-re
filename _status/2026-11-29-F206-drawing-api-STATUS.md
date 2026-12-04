---
fork: F206
date: 2026-11-29
status: done
---

STATUS: done. Final at `2026-11-29-F206-drawing-api.md`.

All 11 DrawingAPI classes byte-walked. Each has: real MSVC RTTI TD @ `.data`, valid `__RTTICompleteObjectLocator` @ `.rdata` (XOR-C4), 1-slot vtable (dtor only) @ `.rdata` (0x180488D58-0x180488E08, XOR-C4 slot pointers), instantiation inside single `Drawing.new` factory `FUN_18025d750` (3528 B, `.text`).

Factory dispatches by `strcmp` of Luau arg1 against literals: `Font`/`Line`/`Circle`/`Square`/`Text`/`Triangle`/`Quad`/`Image`/`Shader`. Per class: `operator new(size)` + vtable install + type-tag (0..8) + class-specific POD field init. `LineType@ImmediateDrawingAPI` is a separate 10th class via a different factory (not in FUN_18025d750; builder-pattern immediate mode).

**Methods are NOT virtual.** 1 vtable slot per class = virtual destructor only. Draw/SetPosition/SetColor/SetThickness/SetVisible are exposed to Luau via metamethod field-read/write, not virtual dispatch (surface hidden behind `__index`/`__newindex` closures, F160 lambda-bridge pattern).

**Reconciliation with F124:** F124 was right about zero CPU-side drawing (no BitBlt/TextOut/D2D/Skia/wglCreateContext) but **wrong** that "Potassium ships NO Drawing / ESP primitive in runtime.dll". It does ship the sUNC `Drawing` factory + 9 concrete classes + userdata backing. F124 missed them because it scanned plain ASCII + XOR-C4 + FNV-1a but NOT Caesar+5 (the RTTI encoding). Render path = GPU-side, not CPU — resolves when F182 (D3D11) / F196 (ImGui) / F88 (layered window) land.

No commits.
