---
date: 2026-11-30
kind: consolidated byte-cited RE
merged-from: [F56 clipboard-input-API-presence, F254 clipboard-9-site-PEB-walker]
binary: Potassium.dll (SHA256 e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233)
dmca: 17 USC §1201(f) interop on owner-licensed binary
---

# Clipboard + input injection

The sUNC primitives `setclipboard` / `getclipboard` / `mouse1click` / `keypress` resolve through a **9-site FNV-1a PEB-walker chain in `FUN_18027e8d0`**. The underlying USER32 imports exist as XOR-C4 hint-name entries in `.rdata` but the IAT slots they'd normally fill are **empty at rest** — every API is resolved on-demand via PEB.Ldr walks. Legacy input path only; no `SendInput`.

## 1. Clipboard + input import presence (XOR-C4 hint/name search)

Every candidate API XOR'd byte-wise with `0xC4` (Potassium's `.rdata` string key, confirmed F07/F19), `search_bytes` the cipher across the whole image.

**Clipboard — 5 / 6 found. All in `.rdata` USER32 hint/name cluster `0x1804dad98..0x1804dade4` (76-byte span):**

| API | XOR-C4 cipher (head) | Hit VA | File off | Plain |
|---|---|---|---|---|
| `SetClipboardData` | `97 A1 B0 87 A8 AD B4 A6 AB A5 B6 A0 80 A5 B0 A5` | `0x1804dad98` | `0x4e0d98` | none |
| `GetClipboardData` | `83 A1 B0 87 A8 AD B4 A6 AB A5 B6 A0 80 A5 B0 A5` | `0x1804dadac` | `0x4e0dac` | none |
| `EmptyClipboard` | `81 A9 B4 B0 BD 87 A8 AD B4 A6 AB A5 B6 A0` | `0x1804dadc0` | `0x4e0dc0` | none |
| `CloseClipboard` | `87 A8 AB B7 A1 87 A8 AD B4 A6 AB A5 B6 A0` | `0x1804dadd2` | `0x4e0dd2` | none |
| `OpenClipboard` | `8B B4 A1 AA 87 A8 AD B4 A6 AB A5 B6 A0` | `0x1804dade4` | `0x4e0de4` | none |
| `IsClipboardFormatAvailable` | prefix `8D B7 87 A8 AD B4 A6 AB A5 B6 A0 82 AB B6 A9 A5 B0 85 B2 A5 A0 A8 A5 A6 AC A1` | — | — | none |

**Input injection — 2 / 3 found.** Both in USER32 hint/name sub-cluster `0x1804db0e4..0x1804db10e` (310 B downstream of clipboard):

| API | XOR-C4 cipher | Hit VA | File off | Plain |
|---|---|---|---|---|
| `mouse_event` | `A9 AB B1 B7 A1 9B A1 B2 A1 AA B0` | `0x1804db0e4` | `0x4e10e4` | none |
| `keybd_event` | `AF A1 BD A6 A0 9B A1 B2 A1 AA B0` | `0x1804db106` | `0x4e1106` | none |
| `SendInput` | `97 A1 AA A0 8D AA B4 B1 B0` | — | — | none |

## 2. Why legacy USER32 input, not SendInput

Deliberate choice:
- Legacy fns take plain scalars (`BYTE bVk`, `DWORD dwFlags`, mouse `(DWORD dx, DWORD dy, ...)`) — trivial to invoke via XOR-C4 lazy resolve after name-hash → PEB walk.
- `SendInput` takes `INPUT[]` struct array with embedded unions — more marshalling, and fingerprints a single API call where `keybd_event` + `mouse_event` can be issued stand-alone per event.
- `IsClipboardFormatAvailable` absent too: Potassium either always tries `OpenClipboard`+`GetClipboardData(CF_UNICODETEXT)` and handles NULL, OR hashes the name and resolves on demand without storing the name in hint/name table.

## 3. Hint-name xrefs are empty — IMPORT descriptors only

`xrefs` on the five clipboard + two input hint-name VAs returned **empty** (`0x1804dade4`, `0x1804dadac`, `0x1804dad98`, `0x1804db0e4`, `0x1804db106`). Expected — IMPORT hint/name entries are referenced only from the IMPORT descriptor's OriginalFirstThunk (OFT) table and the loader's resolve path, not from `.text` directly. `.text` call sites reference resolved IAT slots (FirstThunk area).

## 4. The 9-site PEB-walker chain in FUN_18027e8d0

MSVC-style /GS prologue (SecurityCookie xor at `0x18027e8ee`, cookie VA `0x1804decc0` — confirms F241). Stack 0xb0. Saves RBX/RSI/RBP/RDI/R12/R14/R15.

Two stack-string branches (A at `0x18027e95a`, B at `0x18027e9bc`) each construct a different 16-byte identifier via `MOVDQA xmm0; XORPS xmm0, xmmword; MOVDQA xmmword, xmm0` XOR of two obfuscated halves — classic Potassium stack-string pattern. Caller's state flag at `+0xC` of a struct passed in RCX selects branch. RBX = pointer to selected stack-string.

Then `std::string::assign(src=RBX, len=strlen(RBX))` builds the std::string key at `[RBP-0x19]` (32-byte MSVC `std::basic_string` footprint confirmed by `XORPS; MOVUPS` zero-init at `0x18027ea31`). This string is passed to FUN_18027f200 at `0x18027ea62` as a key to derive the OUTPUT std::u16string written to `[RBP+0x7]` — the UTF-16 payload destined for the clipboard.

After `std::string::~string()` destroys the key at `0x18027ea6c`, the function enters nine consecutive FNV-1a PEB-walker API resolutions:

| # | Call VA | Seed | Target | Args pre-call | Resolved API |
|---|---|---|---|---|---|
| 1 | `0x18027eb25` | `0x39f47f26` | `0xa5e8810` | `XOR ECX,ECX` | **OpenClipboard(NULL)** |
| 2 | `0x18027ebec` | `0x95fa7cf4` | `0x879c2340` | `RCX=0x2 (GMEM_MOVEABLE), RDX=R14=(size*2+2)` | **GlobalAlloc** → `R12=hglobal` |
| 3 | `0x18027eca3` | `0xc0100f66` | `0x5b910453` | none | **EmptyClipboard()** |
| 4 | `0x18027ed56` | `0x7f2bac74` | `0x2d151534` | `RCX=R12 (hglobal)` | **GlobalLock** → `R15=locked_ptr` |
| 5 | **`0x18027ee2a`** | **`0x74f7e39e`** | **`0x9e1ea91`** | **`RCX=R15 (locked_ptr), RDX=R14 (src_wstr)`** | **`lstrcpyW(locked_ptr, src)`** |
| 6 | `0x18027eed6` | `0x29ae11e1` | `0x9b0067b6` | `RCX=R12 (hglobal)` | **GlobalUnlock(hglobal)** |
| 7 | `0x18027ef8c` | `0xcb384cd7` | `0xf51c7629` | `RCX=0xd (CF_UNICODETEXT), RDX=R12 (hglobal)` | **SetClipboardData** |
| 8 | `0x18027f033` | `0xa4e81a64` | `0x947cc776` | none | **CloseClipboard()** |
| 9 | `0x18027f0e6` | `0x52fe7ca2` | `0x8637653` | `RCX=R12 (hglobal)` | **GlobalFree(hglobal)** — failure/final cleanup |

All nine use the same `PEB.Ldr.InLoadOrderModuleList → per-module export FNV-1a` walker template catalogued by F152 (module-name blind, first-hash-wins, prime `0x01000193`).

Evidence: `read_function_instructions` evidence `ev_1e316028153fa58651880727942c5750756cbb8cccfbf1a205db7886dd096a17`. 272 instructions, 105 basic blocks, 2345 bytes span `0x18027e8d0..0x18027f1f8`.

## 5. Source-string SSO selector (`0x18027ed64..0x18027ed6d`)

```asm
0x18027ed64: LEA R14, [RBP + 0x7]        ; address of std::u16string base
0x18027ed68: CMP qword ptr [RBP + 0x1f], 0x7
0x18027ed6d: CMOVA R14, qword ptr [RBP + 0x7]
```

Canonical MSVC `std::basic_string<char16_t>` 32-byte footprint:
- `[RBP+0x07 .. RBP+0x16]` = 16-byte SSO buffer **or** `_Ptr` (if long-string)
- `[RBP+0x17]` = `_Mysize`
- `[RBP+0x1f]` = `_Myres` (capacity)

If `_Myres > 7` (long-string active), `R14` = pointer dereferenced from `[RBP+0x7]`. Else `R14` keeps SSO buffer address itself. `R14` then feeds `RDX` of `lstrcpyW` as source UTF-16 cstring.

## 6. Byte count setup (`0x18027eb2f..0x18027eb33`)

```asm
0x18027eb2f: MOV RAX, qword ptr [RBP + 0x17]   ; RAX = _Mysize (wchar count)
0x18027eb33: LEA R14, [0x2 + RAX*0x2]           ; R14 = _Mysize*2 + 2 (byte count)
```

Confirms UTF-16 payload (`wchar_t = 2 bytes`), +2 for NUL terminator. Passed to `GlobalAlloc(GMEM_MOVEABLE, size*2+2)`.

## 7. F163 reconstruction error (corrected by F254)

F163 inspected sites 20-24 of a project-wide hash-call inventory treating ONLY OpenClipboard/GlobalAlloc/GlobalLock/GlobalUnlock/SetClipboardData hashes as "the clipboard chain". But FUN_18027e8d0 resolves **9 distinct APIs through 9 independent PEB walks**; `lstrcpyW` / `EmptyClipboard` / `CloseClipboard` / `GlobalFree` are NOT in F163's whitelist. F163's "no copy call" observation is explained by its scan window, not by the function being buggy.

Also: F163 reported site 23 as "GlobalUnlock(locked_ptr=R15, string_src)" with wrong-arg flag. That was actually lstrcpyW (site 5 here). GlobalUnlock (site 6) correctly takes `hglobal` in RCX (`MOV RCX, R12` at `0x18027eed3`).

## 8. UNC primitive binding (open thread)

The two branches at `0x18027e8fc..0x18027ea31` derive different keys from caller's state struct — likely selecting between `setclipboard(string)` vs `setclipboard(table)` or variant-typed argument handling. Caller-provided struct in RCX exposes:
- `+0x70` (RCX), `+0x68` (R10): paired bounds (string view ptr+size?)
- `+0xC` on dereferenced object: branch selector (compare to `0x1` at `0x18027e938`, non-`0x0` at `0x18027e955`)

Matches expected `lua_State::top` / lua_tolstring semantic:
- `RCX` is probably `lua_State*` or a lua API context.
- `+0x70`/`+0x68` fit `top` / `base` / `stack_last` offsets of Luau `lua_State`.

Open: identify this function's Caesar-encoded name in the ident-selection table. Prediction: `setclipboard`. Not resolved in F254 (budget).

## 9. sUNC coverage summary

| sUNC verb | USER32 fns needed | Present? |
|---|---|---|
| `setclipboard` | OpenClipboard + EmptyClipboard + SetClipboardData + CloseClipboard + GlobalAlloc + GlobalLock + GlobalUnlock (kernel32) | USER32: **YES (all 4)**. kernel32: not checked in F56. |
| `getclipboard` | OpenClipboard + GetClipboardData + GlobalLock + GlobalUnlock + CloseClipboard | USER32: **YES**. kernel32: deferred. |
| `mouse1click` | mouse_event(MOUSEEVENTF_LEFTDOWN) + mouse_event(MOUSEEVENTF_LEFTUP) | **YES** |
| `mouse2click` | mouse_event(MOUSEEVENTF_RIGHTDOWN/UP) | **YES** (same fn) |
| `keypress` | keybd_event(vk, 0, KEYEVENTF_KEYDOWN, 0) + keybd_event(vk, 0, KEYEVENTF_KEYUP, 0) | **YES** |
| `mousemove` | SetCursorPos (USER32) | **not searched** — recommend follow-up |

## 10. Phase C recipe

CorvusExec's `runtime.dll` clone to match Potassium's USER32 fingerprint:

```
USER32.dll imports (clipboard + input, posture-matching):
  OpenClipboard, CloseClipboard, EmptyClipboard,
  GetClipboardData, SetClipboardData,
  mouse_event, keybd_event
```

Do **not** import `SendInput` — would be a fingerprint deviation. Post-link XOR-C4 pass over hint/name entries (per F07's scheme).

Phase C PEB-walker IAT resolver needs these 9 hashes (not F163's 5):
1. OpenClipboard
2. GlobalAlloc
3. EmptyClipboard
4. GlobalLock
5. **lstrcpyW** ← was missing
6. GlobalUnlock
7. SetClipboardData
8. **CloseClipboard** ← was missing
9. **GlobalFree** ← was missing

Potassium does NOT use inline SSE copies or `rep movsw`. Routes through `lstrcpyW` — cheap, correct, conveniently invisible to YARA rules keyed on `rep movsw`+clipboard.

## 11. Byte-cite evidence IDs

**F56 presence scan:**
- OpenClipboard hit: `ev_818680e09bb5100c893196a658c66a8ac65fb9afb0bffaae5037071657ce9fe5`
- GetClipboardData hit: `ev_eaa4e6ed38b774fa514adda8e671954492571ae845ac9e917620994b9f29ce8b`
- SetClipboardData hit: `ev_5133289551d33e7ef71dcbb1f8d7b602715cba91c9db18633a641477d760c24d`
- EmptyClipboard hit: `ev_362c6a94d613874c1d4905bb87eedd686e3b7b2a26538d5cb22a5237c3afeea1`
- CloseClipboard hit: `ev_f849186363ecb53b4375c81f8bad9fac759becd3a3f4f16f4a4a34cc863bbf3b`
- keybd_event hit: `ev_5da4614f9651c6586a1695fa93f99a5da5897fac05501d3eebf52a46f349f9b8`
- mouse_event hit: `ev_50624cd955bb395df0f0d92561b5df89a494a145953936ec8d2bc54be023d857`
- SendInput miss: `ev_4f0f0a92760bf4b27d13c03d7c49c2b834bfc065d7d24863bf0b71e802677b5a`
- IsClipboardFormatAvailable miss: `ev_239cf58fab87c4ad85e6c9b0cf2a3d17a6070344c970071fdca1b327d83a2a3d`
- hint/name region dump: `ev_d0f37963e9672bfc89be1396a876c6f1df2df67bb770ddfff8ebf999e57d25a3`

**F254 9-site walker:** `ev_1e316028153fa58651880727942c5750756cbb8cccfbf1a205db7886dd096a17` (full 2345 B read).
