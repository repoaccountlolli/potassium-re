# F125 STATUS — WndProc handler + window creation

- **Started:** 2026-11-29
- **Binary:** `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll`
- **Scope:** RegisterClassExW / CreateWindowExW / DefWindowProcW call sites, WndProc dispatch, class name + title (XOR-C4), Phase C F9-print verdict
- **Status:** DONE (partial — surface fully mapped, WndProc body blocked by XOR-C4 resolver)
- **Deliverable:** `2026-11-29-F125-wndproc.md`

## What's in the deliverable

- 36-API USER32 cluster @ `0x1804daf00` enumerated (window / message loop / state / attrs / paint / input / hotkey / clipboard / cursor)
- `RegisterClassExW` @ name VA `0x1804daf92`, IAT slot `0x1804da258`, OFT `0x1803eb810`
- `CreateWindowExW` @ name VA `0x1804dafca`
- `DefWindowProcW` @ name VA `0x1804db088`
- **Phase C verdict: NO own-HWND needed for F9 print.** F9 print = host `print` via cb.preresume on captured L. Potassium's 36-API USER32 cluster serves its own overlay UI, not F9 text output. Phase C `runtime.cpp` omits USER32 imports.

## What's queued for follow-up (separate fork)

- WndProc body VA — xrefs blocked by XOR-C4 IAT resolver trampoline (REA xrefs timed out at 1800s)
- Class name + window title strings — "Potassium" literal absent (search_strings confirmed 0 hits)
- WM_PAINT / WM_INPUT / WM_HOTKEY handlers — downstream of WndProc body
- WNDCLASSEXW struct instance in `.data` — cheap `search_bytes` pass pending

## Byte-cite audit

All offsets map against `Plans/2026-11-29-potassium-copy-pivot.md` §1 (image base `0x180000000`, `.rdata` `0x1803EB000-0x1804DD7FF`). Binary sha256 confirmed via `open_binary` this session: `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233`.
