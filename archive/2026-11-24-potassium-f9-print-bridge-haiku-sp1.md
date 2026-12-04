---
date: 2026-11-24
kind: reverse-engineering (static, read-only, byte-level)
status: partial — the F9 print bridge is NOT located in bytes; the static pass narrows it and rules out several candidates
target:
  path: C:/Users/dasti/Downloads/CorvusExec/OpXOyuApWKTlFzrV/bin/Potassium.dll
  sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
  image_base: 0x180000000
  entry_point_rva: 0x3d7190 (VA 0x1803d7190, inside .text)
dmca: 17 USC § 1201(f) interop on lawfully-held binary
scripts (scratchpad):
  - C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\7077a814-bc6b-4673-b38f-50a75f00c569\scratchpad\re-pota-f9-haiku-sp1\scan_rdata.py
  - C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\7077a814-bc6b-4673-b38f-50a75f00c569\scratchpad\re-pota-f9-haiku-sp1\xref_print.py
  - C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\7077a814-bc6b-4673-b38f-50a75f00c569\scratchpad\re-pota-f9-haiku-sp1\disasm_ctx.py
  - C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\7077a814-bc6b-4673-b38f-50a75f00c569\scratchpad\re-pota-f9-haiku-sp1\tables_and_slots.py
  - C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\7077a814-bc6b-4673-b38f-50a75f00c569\scratchpad\re-pota-f9-haiku-sp1\table_and_sweep.py
  - C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\7077a814-bc6b-4673-b38f-50a75f00c569\scratchpad\re-pota-f9-haiku-sp1\ctx_stores.py
---

# Potassium F9 print bridge — static byte pass

## Headline

Static bytes do not show a Potassium-owned print bridge to F9: no Roblox log-sink or Luau API name exists in the decoded `.rdata`, and the only `print` string sits in a keyword table with no code pointer, so the mechanism is still open; the prior "fall-through to host `print`" reading remains a hypothesis that this pass neither confirms nor refutes.

## 0. Section layout and encoding (byte-verified this pass)

| Section | VA | VSize | Raw off | Raw size | Encoding observed |
|---|---|---|---|---|---|
| `.text` | 0x180001000 | 0x3e9e00 | 0x400 | 0x3e9e00 | **plaintext**: raw count of `40 53 48 83 ec` = 682, after XOR-0xC4 = 0 |
| `.rdata` | 0x1803eb000 | 0xf2748 | 0x3ea200 | 0xf2800 | **XOR-0xC4**: raw count of ASCII runs for `print`, `GetProcAddress`, `KERNEL32.dll` = 0; decoded = 6, 1, 1 |
| `.data` | 0x1804de000 | 0x1b0e8 | 0x4dca00 | 0xba00 | not examined |

Header facts (pefile): export data directory VA 0 / size 0, so **the binary has no export table at all**. The task's assumed `run` export does not exist. Import data directory RVA 0x4d982c, size 540, lives inside the XOR-encoded `.rdata`. Its name table was not re-enumerated in this pass. The "902 slots / 451 APIs" figure from the prior notes is not re-verified here.

Note: the `.text` section is clear-text, which contradicts the idea that `.text` is XOR-encoded. Only `.rdata` carries the 0xC4 mask in the bytes checked here.

## 1. XOR-decode string hits (`.rdata`, key 0xC4)

Each hit: decoded VA, file offset = 0x3ea200 + (VA - 0x1803eb000).

| Ticket string | Decoded hits | Decoded VA(s) | Context |
|---|---|---|---|
| `print` | 6 | 0x1803fe9ef (`quoted-printable`), 0x180423f08 (`print ticket_flags (0x%02x)`), 0x18047f59c (`print`, file 0x47e79c), 0x1804dc989, 0x1804dc9d7, 0x1804dcaf7 | libcurl debug text, and a keyword table (see §3) |
| `warn` | 1 | 0x18040a8b8 | `warning: unsupported value passed to CURLOPT_SOCKS5_AUTH: %u` (libcurl) |
| `GetProcAddress` | 1 | 0x1804dabfa | import-name string |
| `ntdll` | 3 | 0x180405b8c, 0x18047e858, 0x1804dc756 | import / libcurl |
| `LoadLibrary` | 3 | 0x1804010e0, 0x1804dabce, 0x1804dd2a2 | import / libcurl |
| `LogService` | 0 | — | — |
| `MessageOut` | 0 | — | — |
| `DevConsole` | 0 | — | — |
| `luau_print` | 0 | — | — |
| `lua_pushcfunction` | 0 | — | — |
| `luaL_openlibs` | 0 | — | — |
| `luaopen` | 0 | — | — |
| `TaskScheduler` | 0 | — | — |
| `ScriptContext` | 0 | — | — |
| `RBX::` | 0 | — | — |
| `lua_` / `luaL_` (any) | 0 | — | — |

A regex sweep of all decoded printable runs (~14.5k) for `print|warn|log|console|lua|rbx|roblox|task|scriptcontext|luau` yields only libcurl, OpenSSL and CRT text (`Login denied`, `WARNING: failed to save cookies`, `__stdio_common_vsprintf`, `log10`, `log2`). No Roblox-side name appears.

Consequence: zero decoded Roblox or Luau API names exist in `.rdata`. Any host symbol Potassium uses must come from somewhere other than a name string in this image, for example a runtime-computed or hashed lookup. The FNV-1a claim in `RE/fnv1a-potassium-api-reverse-2026-11-14.md` was not re-checked in this pass.

## 2. IAT pool and Roblox-shape names (ticket item 2)

Not re-enumerated. Answer from the string set: no `RBX::LogService::MessageOut`-shape name is present in decoded `.rdata` (the `MessageOut` and `LogService` hit counts are both 0). Whether any IAT slot resolves to a Roblox-side pointer cannot be answered from names. The import pool is XOR-encoded and resolves only to Win32/CRT/libcurl-side names (`GetProcAddress`, `ntdll`, `LoadLibrary` strings above).

## 3. The `print` keyword table (not a function registration)

`print` at decoded VA 0x18047f59c is one entry in a keyword list: `remove, string, vector, all, ALL, FETCH, READ, SELECT, TOP, DEFAULT, USER, UID, function, null, print, lower, upper, vector too long, invalid vector subscript`. The record at 0x18047f1f0 is a 16-byte-stride record of shape `{u32 tag=5, u32 index, qword name_ptr, qword desc_ptr}`:

- 0x18047f1e8: `0x0000000200000005`
- 0x18047f1f0: `0x000000018047f59c` (name `print`)
- 0x18047f1f8: `0x000000018047f6c8` (decoded descriptor string VA, not code)

No `.text` pointer appears in the record. This is the only qword in decoded `.rdata` pointing at 0x18047f59c. So it is not a `luaL_Reg {name, func}` registration.

Code that reads this keyword: raw `.text` at file 0x35ad5b (VA 0x18035b95b):

```
0x18035b954  49 8b c9                   mov rcx, r9
0x18035b957  48 8d 14 24                lea rdx, [rsp]
0x18035b95b  4c 8d 05 3a 3c 12 00       lea r8, [rip + 0x123c3a]   ; r8 = 0x18047f59c  ("print")
0x18035b962  0f b6 04 0a                movzx eax, byte ptr [rdx + rcx]
0x18035b966  48 ff c1                   inc rcx
0x18035b969  41 3a 44 08 ff             cmp al, byte ptr [r8 + rcx - 1]
0x18035b96e  75 0b                      jne 0x18035b97b
0x18035b970  48 83 f9 06                cmp rcx, 6
0x18035b974  75 ec                      jne 0x18035b962
0x18035b976  41 8b c1                   mov eax, r9d
```

This is a byte-compare keyword matcher (a 6-byte compare, `print` plus NUL). It classifies an input token. It has no print side effect in the disassembly shown.

## 4. Disassembly of the `warn` reference (libcurl)

Raw `.text` at VA 0x180354532 (file 0x353932):

```
0x180354527  44 8b c5                   mov r8d, ebp
0x18035452a  f7 c5 fa ff ff ff          test ebp, 0xfffffffa
0x180354530  74 0f                      je 0x180354541
0x180354532  48 8d 15 7f 63 0b 00       lea rdx, [rip + 0xb637f]   ; 0x18040a8b8 "warning: unsupported value passed to CURLOPT_SOCKS5_AUTH"
0x180354539  48 8b ce                   mov rcx, rsi
0x18035453c  e8 2f 4b fc ff             call 0x180319070
```

This is a libcurl warning emission, not a Roblox log path.

## 5. Candidate write sites to `gS+0x6F8` (preresume slot, prior-notes claim)

Linear sweep of 121 100 `.text` instructions. `mov qword ptr [reg + 0x6f8], reg` sites found: 5.

| Store VA | File off | Instruction | Base | Source of stored value |
|---|---|---|---|---|
| 0x180001b48 | 0xf48 | `mov qword ptr [rbp + 0x6f8], rax` | rbp | not examined |
| 0x180051003 | — | `mov qword ptr [rsp + 0x6f8], rax` | rsp (stack) | not examined |
| 0x18005757f | — | `mov qword ptr [rsp + 0x6f8], rax` | rsp (stack) | not examined |
| 0x180074920 | 0x73d20 | `mov qword ptr [rbp + 0x6f8], rax` | rbp | immediate `movabs` chain via `[rbp+0x1b80]` |
| 0x18008a411 | 0x89811 | `mov qword ptr [rbp + 0x6f8], rax` | rbp | `movabs` into `[rsp+0x28]`, reloaded to rax |

Disassembly of 0x180074920 and 0x18008a411 (ctx_stores.py): the stored qword is built from `movabs` immediates (`0x4c5dd4e848258e25`, `0x837e9c006711c36c`, `0xb7842791b65ba5da`, ...), not from a `GetModuleHandle`-derived pointer. The base is a frame-local `rbp`, and the neighbouring stores target 0x6e0..0x6f0. This is an immediate-constant builder into a local struct, not a host-`gS` write.

Not verified: the rbp-based store at 0x180001b48 and the two rsp-based stores were not disassembled. Whether any of the five stores writes to a host `global_State` is therefore open. The prior claim "one DATA write `mov qword [rax + 0x6F8], <handler>` with `rax = GetModuleHandleA(NULL) + host_gS_RVA`" is **not supported** by the two sites examined here.

## 6. Other host-slot store sites (context only)

Raw sweep counts of `mov qword ptr [reg + disp32], reg`: `+0x6a8` = 6, `+0x6a0` = 6, `+0x6b8` = 6 (samples 0x1800080b7, 0x18005e17c, 0x180073d06 / 0x180008098, 0x18005e175 / 0x1800082cd, 0x180066c34). Not disassembled in this pass. Prior notes assign `cb.interrupt=+0x6A8`, `cb_base=+0x6A0`, `cb.userthread=+0x6B8`, which these offsets match. Their use is not established here.

## 7. Export and call-tree analysis (ticket items 3 and 4)

- Exports: none. The export directory is empty, so `run` is not an export.
- Call tree from `run`: not applicable. Not followed from the header entry point (RVA 0x3d7190, VA 0x1803d7190) because the call-tree walk was not run in this pass. Next step: disassemble from the entry point with a depth-3 walker over `.text`.
- The prior-note DllMain body at 0x1801f57a0 (`RE/2026-11-24-potassium-dllmain-iat-byte-resolved.md`) and the prior-note DllMain RVA 0x1BD230 (`RE/2026-11-24-potassium-post-dllmain-bridge.md`) disagree with each other and with the header entry point RVA 0x3d7190. Not reconciled here.

## 8. Hypothesis tests (ticket item 5)

- **(a) Potassium registers its own `print` via `lua_pushcfunction`.** Refuted for the static image in the sense that no `lua_pushcfunction`, `luaL_openlibs`, `luaopen`, `luau_print` or `print`-registration record exists. The one `print` entry is a keyword table (§3).
- **(b) Fall-through to host `print` (the prior reading).** Neither confirmed nor refuted by this pass. Consistent with the absence of any Potassium `print` string. Requires a runtime observation or a disassembly of the registration path, which is not in this pass.
- **(c) mt-c.f swap on the host `print` C-closure (Real's mechanism).** Not supported. No write to a C-closure `.f` field has been identified, and the only `print` string is a keyword table entry, not a closure.

## 9. Conclusion

Byte evidence from the decoded `.rdata` and the `.text` sweep does not show how Potassium's F9 print reaches the console. It has no Roblox log-sink name, no Luau API name, and no export; its `print` string is a keyword table entry, and its `warn` string is libcurl. The preresume-slot store that the prior notes rely on is not confirmed: the store sites examined are immediate-constant writes into a local frame. Closing the question needs: (1) disassembly from the header entry point with a depth-3 walk, (2) the import-name table decoded and enumerated to confirm the 451-API pool and any hashed-lookup resolver, and (3) disassembly of the remaining five `+0x6F8` store sites to identify any that write a host `gS` pointer.

## Provenance summary

- Entry RVA 0x3d7190; export dir 0/0; import dir RVA 0x4d982c size 540: pefile header read, this pass.
- `.rdata` XOR-0xC4 decode and string hit VAs: scan_rdata.py, this pass.
- `print` keyword code at VA 0x18035b95b and `warn` at VA 0x180354532: xref_print.py + disasm_ctx.py, this pass.
- `+0x6F8` store sites and disassembly at 0x180074920 / 0x18008a411: table_and_sweep.py + ctx_stores.py, this pass.
- 451-API pool, `run` absence in prior notes, DllMain RVA conflict: prior notes, **not re-verified** here except the export absence.
