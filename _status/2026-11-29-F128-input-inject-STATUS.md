---
fork: F128
scope: SendInput / raw input / keyboard / mouse injection sites
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
status: DONE
started: 2026-11-29
finished: 2026-11-29
deliverable: 2026-11-29-F128-input-inject.md
summary: 44 call sites across 8 user32 APIs. keybd_event (4) + mouse_event (9) + MapVirtualKeyA (5) for injection; GetKeyState (15) + GetAsyncKeyState (7) for polling; SetCursorPos/GetCursorPos (1 each); RegisterRawInputDevices (2, no GetRawInputData reader — own WndProc path). Zero SendInput, zero SetWindowsHookEx, zero BlockInput, zero FNV-hash hits (loader-resolved IAT per F11/F64).
---

# F128 STATUS

Scanning for input-injection API surface: SendInput, keybd_event, mouse_event, GetAsyncKeyState, GetKeyState, RegisterRawInputDevices, GetRawInputData, SetCursorPos, GetCursorPos, MapVirtualKey*.

Approach:
1. Plain ASCII grep in .rdata (API name strings)
2. XOR-0xC4 encoded grep (confirmed obfuscation scheme from F07/F64)
3. FNV-1a 32 hash (seed 0x811C9DC5, prime 0x01000193) of each name, search little-endian in .text
4. xrefs to any hit

Phase-C implication: tells us whether Potassium's injected runtime handles sUNC mouse1click/keypress itself, or defers to external/host.
