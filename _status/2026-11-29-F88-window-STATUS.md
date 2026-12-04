# F88 — window class + HWND management STATUS

STARTED 2026-11-29 20:21 fork F88.
COMPLETED 2026-11-29 20:30 fork F88.

Deliverable: `2026-11-29-F88-window.md` (full report, ~170 lines).

Key finding: **51 user32 APIs** XOR-C4'd in `.rdata:0x1804dae00` — full overlay backend surface (RegisterClassExW + CreateWindowExW + DefWindowProcW + SetLayeredWindowAttributes + raw input + synth input + subclass dispatch). Potassium creates at least one top-level layered window. Rendering not via WM_PAINT — goes through D3D11/DXGI into the layered surface.

Posture read for Phase C: clone needs same user32 surface (or hashed-resolve equivalent) if targeting posture parity. Hashed resolver (Fork E's FUN_1801307b0 pattern) is leaner — no name strings on disk.

Binary opened + closed this session. No commits, no code changes.
