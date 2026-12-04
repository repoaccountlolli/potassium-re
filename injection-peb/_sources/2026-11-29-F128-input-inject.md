---
fork: F128
scope: SendInput / raw input / keyboard / mouse injection sites
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
size: 10,548,736
status: DONE
---

# F128 — input injection / raw input / keyboard+mouse primitives

Scope: Does Potassium's injected runtime own the input-injection + polling primitives behind sUNC `mouse1click` / `mouse2click` / `keypress` / `iskeydown` / `getmouseposition`, and which APIs does it use?

## Verdict (byte-cited)

**Yes — Potassium.dll owns all input primitives in-process. 44 call sites to 8 user32 APIs.**

Legacy path (`keybd_event` + `mouse_event`) chosen over modern `SendInput` → more evasive against anti-cheats that hook `SendInput` specifically. Polling via `GetAsyncKeyState` + `GetKeyState`. Zero global hooks (`SetWindowsHookEx`). Zero `BlockInput`. `RegisterRawInputDevices` called but `GetRawInputData` never — raw-input registration is for its own WndProc path, not polling.

## Methodology

- `pefile` dump of Potassium.dll (not REA — Ghidra bridge was glitched this session).
- Three scans per API name: plain ASCII in `.rdata`/`.text`, XOR-0xC4 encoded (per F07/F64 scheme), FNV-1a 32 LE (seed 0x811C9DC5, prime 0x01000193) in `.text`/`.rdata`.
- Confirmed name hits → derived hint/name RVA → located IAT thunk (FT) + INT thunk (OFT) via XOR-C4-encoded hint-entry-RVA pattern.
- Counted `FF 15 rel32` + `FF 25 rel32` instructions whose RIP-relative operand targets the IAT slot.

## Hint/Name entries found (XOR-0xC4 in `.rdata`)

All 8 input-related imports cluster in the user32.dll hint/name block `0x1804dadf0..0x1804db1a4` (992 bytes, XOR-C4-encoded at rest, bounded by `USER32.dll\0` tag @ `0x1804db188`).

| API | hint/name VA | hint RVA |
|---|---|---|
| GetCursorPos | 0x1804dadf4 | 0x4dadf2 |
| SetCursorPos | 0x1804dae10 | 0x4dae0e |
| GetKeyState | 0x1804db064 | 0x4db062 |
| MapVirtualKeyA | 0x1804db0ac | 0x4db0aa |
| GetAsyncKeyState | 0x1804db0be | 0x4db0bc |
| mouse_event | 0x1804db0e4 | 0x4db0e2 |
| keybd_event | 0x1804db106 | 0x4db104 |
| RegisterRawInputDevices | 0x1804db13e | 0x4db13c |

Adjacent names in the same XOR-C4 block (not input-injection but context for the cluster): `AdjustWindowRectEx`, `BringWindowToTop`, `CallWindowProcW`, `ClientToScreen`, `CreateWindowExW`, `DefWindowProcW`, `DestroyWindow`. Confirms Potassium owns its own native Win32 window + input processing (matches F64's observation that USER32 window/clipboard/raw-input cluster is fully populated).

## IAT thunk slots (XOR-C4-encoded hint-RVA pointer in `.rdata`)

Each API has one IAT entry (First Thunk, called by code) + one INT entry (Original First Thunk, name lookup):

| API | IAT slot (FT) | INT slot (OFT) |
|---|---|---|
| keybd_event | 0x1803eb8a0 | 0x1804da2e8 |
| mouse_event | 0x1803eb8b0 | 0x1804da2f8 |
| GetAsyncKeyState | 0x1803eb8c0 | 0x1804da308 |
| GetKeyState | 0x1803eb870 | 0x1804da2b8 |
| RegisterRawInputDevices | 0x1803eb888 | 0x1804da2d0 |
| SetCursorPos | 0x1803eb758 | 0x1804da1a0 |
| GetCursorPos | 0x1803eb748 | 0x1804da190 |
| MapVirtualKeyA | 0x1803eb8c8 | 0x1804da310 |

## `.text` call sites (`FF 15` / `FF 25` RIP-relative indirect)

**44 total call sites to 8 APIs. Zero `FF 25` (no thunk-trampolines re-exporting these).**

| API | sites | first VA | cluster hint |
|---|---|---|---|
| GetKeyState | **15** | 0x1800d6811 | 3 bands in 0x1800d68xx + 0x1800d70xx + 0x1800d72xx — iskeydown / getkeystate sUNC body |
| mouse_event | **9** | 0x180270169 | tight band 0x180270169..0x1802702a9 (6 sites) + 0x180270406 + 0x1802704ef + 0x18027058c — mouse1click / mouse2click / mousescroll bodies |
| GetAsyncKeyState | **7** | 0x1800e16ed | band 0x1800e16ed..0x1800e1772 — per-key async polling helper + 1 outlier @ 0x1802c1a92 |
| MapVirtualKeyA | **5** | 0x1800e136c | 1 standalone + 4 in keybd_event cluster — translates VK code before injection |
| keybd_event | **4** | 0x18026fffc | band 0x18026fffc..0x180270119 — keypress sUNC body |
| RegisterRawInputDevices | **2** | 0x1802c0ab7 | 0x1802c0ab7 + 0x1802c1adb — likely register + unregister, or register twice with different devices |
| SetCursorPos | **1** | 0x1800d5d91 | mouse1click pre-click cursor move |
| GetCursorPos | **1** | 0x1800d5bd3 | getmouseposition sUNC |

Grouping (by caller VA proximity) suggests ~4 distinct sUNC-binding procedures:

- `0x1800d5bxx..0x1800d5dxx`  — cursor get+set pair (GetCursorPos, SetCursorPos)
- `0x1800d68xx..0x1800d72xx`  — GetKeyState-heavy (iskeydown, getkeystate; 15 sites)
- `0x1800e1xxx`               — MapVirtualKeyA + GetAsyncKeyState (keypress state query / translate)
- `0x18026fxxx..0x180270xxx`  — keybd_event + mouse_event injection core (keypress, mouse1click families)
- `0x1802c0xxx..0x1802c1xxx`  — RegisterRawInputDevices + outlier GetAsyncKeyState (own-WndProc setup + an ambient hotkey check)

## Zero-hit APIs (all encodings)

| API | plain | XOR-C4 | FNV32 LE |
|---|---|---|---|
| **SendInput** | 0 | 0 | 0 |
| GetRawInputData | 0 | 0 | 0 |
| GetRawInputBuffer | 0 | 0 | 0 |
| SetWindowsHookExW / SetWindowsHookExA | 0 | 0 | 0 |
| UnhookWindowsHookEx | 0 | 0 | 0 |
| CallNextHookEx | 0 | 0 | 0 |
| BlockInput | 0 | 0 | 0 |
| GetKeyboardState / SetKeyboardState | 0 | 0 | 0 |
| MapVirtualKeyW / MapVirtualKeyExW | 0 | 0 | 0 |
| VkKeyScanW / VkKeyScanA | 0 | 0 | 0 |
| ToUnicode / ToUnicodeEx | 0 | 0 | 0 |

**FNV-1a 32 hashes computed and searched** (seed 0x811C9DC5, prime 0x01000193, LE 4-byte in `.text`+`.rdata`):

| API | FNV32 |
|---|---|
| SendInput | 0x6bc1ae7d |
| keybd_event | 0x11dc8e6d |
| mouse_event | 0x20785c9b |
| GetAsyncKeyState | 0x95466b05 |
| GetKeyState | 0xd312bcf3 |
| RegisterRawInputDevices | 0xf5c7f00d |
| GetRawInputData | 0xb8419d55 |
| SetCursorPos | 0xa551f935 |
| GetCursorPos | 0x1bad7009 |
| MapVirtualKeyA | 0xc5ce9c8a |

**Zero FNV-1a hash hits for any of the 25 APIs scanned** across `.text` + `.rdata` — confirms Potassium's input APIs are **statically listed in the IMPORT table** (XOR-C4'd at rest, resolved by loader.exe at manual-map time per F11), **not** hash-resolved at runtime via `FUN_1801307b0` + siblings. Only hashing in this surface is for Luau-side dispatch (F23/F31–F33).

## Interpretation

### Why legacy `keybd_event` / `mouse_event` over `SendInput`?

`keybd_event` / `mouse_event` have been "superseded" by Microsoft since 2003, but still work and are commonly hooked **less** by anti-cheats and anti-bot software than `SendInput`. Reusing them reduces one YARA / API-hook signature surface.

### `RegisterRawInputDevices` without `GetRawInputData` — what?

Two call sites and no reader. Three plausible readings — pick one via Phase-C live test:

1. **Own WndProc intercepts `WM_INPUT` directly** without ever calling `GetRawInputData` (the message's `lParam` holds a handle; `DefWindowProcW` consumes it). Lets Potassium's window be in the raw-input routing path, filtering game input, without actually reading what it registered for. Fits the big USER32 window cluster + `DefWindowProcW`, `CallWindowProcW` presence.
2. **Subclass the game's window** to suppress specific input (e.g. ctrl+L kill) by eating `WM_INPUT` / `WM_KEYDOWN` at the WndProc level. Fits the two `RegisterRawInputDevices` calls (register / unregister).
3. **Dormant / vestigial** — code path exists but is gated off.

Reading (1) is most consistent with F57's "no D3D11/DXGI in the DLL" finding (overlay lives elsewhere) + the raw-input registration without reader.

### Zero-hit anti-sync APIs matter

- No `SetWindowsHookEx*` → no global keyboard hook. Lower AC-flag surface.
- No `BlockInput` → never freezes user mouse/keyboard.
- No `GetKeyboardState` / `SetKeyboardState` → no batched state manipulation.
- No `MapVirtualKeyW` (W variant), only `A` → odd but consistent (W is more common; could be a vendored library preference).

## Phase-C recipe for CorvusExec

For sUNC input coverage matching Potassium's posture:

```cpp
// Keypress injection — mirror Potassium's keybd_event cluster
void sUNC_keypress(uint8_t vk) {
    uint8_t scan = (uint8_t)MapVirtualKeyA(vk, MAPVK_VK_TO_VSC); // F128: 5 call sites
    keybd_event(vk, scan, 0, 0);                                 // F128: 4 call sites
}
void sUNC_keyrelease(uint8_t vk) {
    uint8_t scan = (uint8_t)MapVirtualKeyA(vk, MAPVK_VK_TO_VSC);
    keybd_event(vk, scan, KEYEVENTF_KEYUP, 0);
}

// Mouse injection — mirror Potassium's mouse_event cluster
void sUNC_mouse1click() {
    mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0);               // F128: 9 call sites
    mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0);
}

// Cursor — 1 call each in Potassium
POINT sUNC_getmouseposition() { POINT p; GetCursorPos(&p); return p; }
void sUNC_mousemoverel(int dx, int dy) { POINT p; GetCursorPos(&p); SetCursorPos(p.x+dx, p.y+dy); }

// State query — GetKeyState (15 sites) + GetAsyncKeyState (7 sites)
bool sUNC_iskeydown(int vk) { return (GetAsyncKeyState(vk) & 0x8000) != 0; }
```

**Do NOT** use `SendInput` — breaks posture parity, adds new IMPORT, hotter YARA surface.
**Do NOT** add `SetWindowsHookEx` — Potassium ships none.
**Do NOT** add `BlockInput` — same.
**Optional** `RegisterRawInputDevices` for own WndProc (if Phase-E requires UI event path); never add `GetRawInputData`.

All 10 target imports added to the IAT must be XOR-C4-encoded at rest by the post-link scrambler + decoded by loader.exe before `DllMain` fires (per F11, F64, F67).

## Cross-fork reconciliation

- F56 ("Clipboard + input injection") — F128 supersedes F56 on the input half with byte-level call-site counts. F56 covered clipboard separately.
- F57 ("D3D11/DXGI") — 0 D3D11 imports; combined with F128's full USER32 window cluster, overlay must live external (Volcano WebView2 pattern) OR in loader.exe, NOT in runtime.dll.
- F64 (full XOR-C4 string decode) — confirmed USER32 window/clipboard/raw-input cluster at `0x1804DAACA+`; F128 pinpoints the 8 input-API hint/name entries inside that cluster.
- F11 (IAT lazy resolver body) + F64 (loader.exe resolver) — matches F128's zero-FNV-hash finding (loader resolves at map time, runtime calls via direct IAT thunks).

## Deliverable inventory

- `2026-11-29-F128-input-inject-STATUS.md` — DONE marker
- `2026-11-29-F128-input-inject.md` — this file

No commits (Potassium-RE is offvault per owner directive).
