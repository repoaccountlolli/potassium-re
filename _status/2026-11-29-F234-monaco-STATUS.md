---
date: 2026-11-29
fork: F234
scope: Monaco bundle inventory @ bin/monaco/
status: DONE
---

FINAL: `2026-11-29-F234-monaco.md`

Headline: Monaco **0.24.0** (afaa4944..., Mar 2021, VSCode 1.56 era), unmodified. 4.4 MB, 33 files. Only Lua language shipped. Three themes (net-theme-light/dark, PDark Tokyo-Night palette). Single WebWorker (`workerMain.js` 179 KB). 11 NLS packs. Tauri bridge: `GetText`/`SetText`/`SetTheme` + 10 switch toggles + `AddIntellisense`.

**Potassium Lua UNC surface** (from autocomplete catalog):
- Modules: `oth`, `raknet`, `crypt`, `Regex`, `table` (+ standard bit32/coroutine/debug/math/os/string)
- Globals: `Drawing`, `task`, standard Roblox (game/Enum/workspace/script/plugin/_G/_VERSION)
- **New primitives surfaced** (not previously catalogued):
  - `oth.*` — Off-Thread hooking (5 fns)
  - `raknet.*` — packet send-hook + manip (3 fns, exposes RakNetPacket struct)
  - `gethwid()` — confirmed from `crypt.encrypt` example code
  - `table.clear` — Potassium-exposed Luau 0.550+ extension
- Drawing: `Drawing.new(type)` + 4-font enum + 7-shape ImmediateDrawingAPI (Line/Text/Image/Circle/Square/Quad/Triangle)

**Cross-fork confirms**: F203 (17 Drawing classes, 10 retained + 7 immediate) ✓ | F155 (CryptoPP AES stack) ✓ | F190 (std::regex 12 TDs) ✓ | F175 (Tauri WebView2 wrap) ✓.

**Phase F implication**: UNC coverage must add `oth.*`, `raknet.*`, `gethwid`, `crypt.*`, `Drawing.*` to existing sUNC base. Monaco core is MIT portable to corvus_external; autocomplete JSON needs writing from scratch per our own UNC implementation.
