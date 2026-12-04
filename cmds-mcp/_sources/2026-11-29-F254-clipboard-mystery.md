---
date: 2026-11-29
scope: F254 — FUN_18027e8d0 clipboard write mystery
status: RESOLVED
binary: Potassium.dll SHA256 e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
---

# F254 — Clipboard mystery resolved: lstrcpyW is hashed site #5 of 9

## TL;DR

F163's reconstruction missed FOUR of the NINE PEB-walker call-sites in FUN_18027e8d0. The "missing copy between GlobalLock and SetClipboardData" is **`lstrcpyW(locked_ptr, src_data)`** at site 5, hash seed `0x74f7e39e` → target `0x9e1ea91`. Not inlined. Not decoy. Just a kernel32 import that F163's scan window didn't reach.

## Method

Read full 2345-byte body of FUN_18027e8d0 instruction by instruction (`read_function_instructions` evidence `ev_1e316028153fa58651880727942c5750756cbb8cccfbf1a205db7886dd096a17`). Mapped each `CMP R9D, imm32; JZ` convergent branch of the FNV-1a walker to the arg setup immediately before its `CALL` sink, and matched args to Windows API signatures.

## Full walker chain in FUN_18027e8d0

MSVC-style /GS prologue (SecurityCookie xor at `0x18027e8ee`, cookie VA `0x1804decc0` — confirms F241). Stack 0xb0. Saves RBX/RSI/RBP/RDI/R12/R14/R15.

Two stack-string branches (A at `0x18027e95a`, B at `0x18027e9bc`) each construct a different 16-byte identifier via `MOVDQA xmm0; XORPS xmm0, xmmword; MOVDQA xmmword, xmm0` XOR of two obfuscated halves — classic Potassium stack-string pattern. The caller's state flag at `+0xC` of a struct passed in RCX selects branch. RBX = pointer to selected stack-string.

Then `std::string::assign(src=RBX, len=strlen(RBX))` builds the std::string key at `[RBP-0x19]` (32-byte MSVC `std::basic_string` footprint confirmed by the `XORPS; MOVUPS` zero-init at `0x18027ea31`). This string is passed to FUN_18027f200 at `0x18027ea62` as a key to derive the OUTPUT std::u16string written to `[RBP+0x7]` — the UTF-16 payload destined for the clipboard.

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

All nine hits use the same `PEB.Ldr.InLoadOrderModuleList → per-module export FNV-1a` walker template catalogued by F152 (module-name blind, first-hash-wins, prime `0x01000193`). F163's site 20-24 window stopped at SetClipboardData and did not count EmptyClipboard (site 3), **lstrcpyW** (site 5), CloseClipboard (site 8), or GlobalFree (site 9).

## Source-string SSO selector

At `0x18027ed64-0x18027ed6d`:

```
0x18027ed64: LEA R14, [RBP + 0x7]        ; address of std::u16string base
0x18027ed68: CMP qword ptr [RBP + 0x1f], 0x7
0x18027ed6d: CMOVA R14, qword ptr [RBP + 0x7]
```

Canonical MSVC `std::basic_string<char16_t>` 32-byte footprint:
- `[RBP+0x07 .. RBP+0x16]` = 16-byte SSO buffer **or** `_Ptr` (if long-string)
- `[RBP+0x17]` = `_Mysize`
- `[RBP+0x1f]` = `_Myres` (capacity)

If `_Myres > 7` (long-string active), `R14` = pointer dereferenced from `[RBP+0x7]`. Else `R14` keeps the SSO buffer address itself. `R14` then feeds `RDX` of `lstrcpyW` as the source UTF-16 cstring. Size passed to GlobalAlloc as `(_Mysize * 2) + 2` (bytes = chars*sizeof(wchar_t) + NUL terminator).

## Byte count setup

At `0x18027eb2f-0x18027eb33`:

```
0x18027eb2f: MOV RAX, qword ptr [RBP + 0x17]   ; RAX = _Mysize (wchar count)
0x18027eb33: LEA R14, [0x2 + RAX*0x2]           ; R14 = _Mysize*2 + 2 (byte count)
```

Confirms UTF-16 payload (`wchar_t = 2 bytes`), +2 for NUL terminator.

## Why F163 mis-classified

F163 inspected sites 20-24 of a project-wide hash-call inventory that treated ONLY the hashes matching OpenClipboard/GlobalAlloc/GlobalLock/GlobalUnlock/SetClipboardData as "the clipboard chain". But FUN_18027e8d0 actually resolves 9 distinct APIs through 9 independent PEB walks, and `lstrcpyW` / `EmptyClipboard` / `CloseClipboard` / `GlobalFree` are NOT in that whitelist. F163's "no copy call" observation is explained by its scan window, not by the function being buggy.

Also: F163 reported site 23 as "GlobalUnlock(locked_ptr=R15, string_src)" with the wrong-arg flag. That was actually lstrcpyW (site 5 here). GlobalUnlock (site 6 here) correctly takes `hglobal` in RCX (`MOV RCX, R12` at `0x18027eed3`).

## UNC primitive binding (open thread)

The two branches at `0x18027e8fc-0x18027ea31` derive different keys from the caller's state struct — likely selecting between `setclipboard(string)` vs `setclipboard(table)` or variant-typed argument handling. The caller-provided struct in RCX exposes:
- `+0x70` (RCX), `+0x68` (R10): paired bounds (string view ptr+size?)
- `+0xC` on dereferenced object: branch selector (compare to `0x1` at `0x18027e938`, non-`0x0` at `0x18027e955`)

This matches the expected `lua_State::top` / lua_tolstring semantic:
- `RCX` is probably `lua_State*` or a lua API context.
- `+0x70`/`+0x68` fit `top` / `base` / `stack_last` offsets of Luau `lua_State`.

Open: identify this function's Caesar-encoded name in the ident-selection table. Prediction: `setclipboard`. Not resolved this fork (budget).

## Phase C implication

CorvusExec's `setclipboard` UNC must:
1. Accept Luau string (UTF-8).
2. MultiByteToWideChar → UTF-16 `std::u16string` (or equivalent heap/SSO buffer).
3. OpenClipboard(NULL) → EmptyClipboard() → GlobalAlloc(GMEM_MOVEABLE, size*2+2) → GlobalLock → lstrcpyW → GlobalUnlock → SetClipboardData(CF_UNICODETEXT) → CloseClipboard.
4. On any failure → GlobalFree(hglobal) fallback.

Potassium does NOT use inline SSE copies or `rep movsw`. It routes through `lstrcpyW` — cheap, correct, and conveniently invisible to YARA rules keyed on `rep movsw`+clipboard.

Phase C's PEB-walker IAT resolver needs to add `lstrcpyW`, `EmptyClipboard`, `CloseClipboard`, and `GlobalFree` as additional hashes beyond F163's five — nine total for a parity-spec clipboard path.

## Deliverable integrity

All byte references verifiable from one tool call: `read_function_instructions` evidence `ev_1e316028153fa58651880727942c5750756cbb8cccfbf1a205db7886dd096a17`. 272 instructions, 105 basic blocks, 2345 bytes span `0x18027e8d0..0x18027f1f8`. No synthesis; every row in the chain table traceable to an explicit instruction above.
