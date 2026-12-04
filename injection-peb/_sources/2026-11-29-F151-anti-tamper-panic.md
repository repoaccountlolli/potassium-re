# F151 — FUN_18022a890 walk: NOT anti-tamper panic, actually JSON command handler

**Binary:** `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll`
SHA256: `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233`
**Scope:** Who calls FUN_18022a890, what triggers it, what message string, exit code.
**Verdict:** Prior fork's "anti-tamper panic (MessageBox + ExitProcess)" framing is **partially wrong**. The MessageBox+ExitProcess branch exists, but it is a **malformed-JSON parse-error path** inside an IPC command handler — not an anti-tamper CRC/debugger/module check.

---

## 1. Byte-cited structural facts (REA this session)

| Field | Value | Source |
|---|---|---|
| Entry VA | `0x18022a890` | procedure_info |
| Length | 5,624 bytes | procedure_info `length` |
| Basic blocks | 183 | procedure_info `basicblock_count` |
| /GS cookie prolog | `local_58 = DAT_1804decc0 ^ (ulonglong)auStack_228` | pseudo-code line 1 |
| Signature | `void FUN_18022a890(longlong *param_1)` | pseudo-code |
| Static callers | **0 direct CALL xrefs** | procedure_callers `normalized_result:[]` |
| Address-taken xrefs | `0x18022cc75`, `0x18022cc7c` (lea operand inside FUN_18022bee0), `0x180507a10` (.data table slot) | xrefs |

Zero direct `CALL rel32` reaches this proc. It is **installed as a function pointer** by its registrar and dispatched indirectly.

## 2. Who calls it — FUN_18022bee0 registrar

### 2.1 The lea sites inside FUN_18022bee0

xrefs 0x18022cc75 and 0x18022cc7c are two operand slices of the **same instruction**:
`0x18022cc75: 48 8d 05 14 dc ff ff    lea rax, [rip - 0x23EC]    ; → 0x18022a890`
(verified by reading bytes at `0x18022cc50..0x18022cab0` and computing `0x18022cc75 + 7 + 0xFFFFDC14 = 0x18022a890`)

### 2.2 The std::function construction (pseudo-code slice, FUN_18022bee0 tail)

```c
local_238 = &DAT_180485b28;   // vtable pointer — lambda class vtable
local_230 = FUN_18022a890;    // the invoke/handler function
local_200 = &local_238;       // pointer to the (vtable, fn) pair
FUN_1801241f0(*state + 0x588, &local_238);  // install into dispatch slot at state+0x588
// virtual destructor via vtable[4] (slot +0x20)
if (local_200 != 0) (**(code **)(*local_200 + 0x20))(local_200, ...);
FUN_180123480(*plVar4);
return;
```

This is the canonical **std::function<void(T&)>** copy-construction and installation. FUN_18022a890 is the lambda's invoke target.

### 2.3 vtable at `DAT_180485b28` (XOR-C4 decoded)

Raw bytes @ 0x180485b28 (64 B):
```
d4f8e644c5c4c4c4  d4f8e644c5c4c4c4  c4f8e644c5c4c4c4  34ffe644c5c4c4c4
7481d644c5c4c4c4  9442d544c5c4c4c4  5cac8d44c5c4c4c4  0063e644c5c4c4c4
```
Each qword XOR-0xC4 per byte decodes to:
| Slot | VA | Role (inferred) |
|---|---|---|
| +0x00 | `0x180223C10` | destroy / dealloc |
| +0x08 | `0x180223C10` | destroy / dealloc (duplicate) |
| +0x10 | `0x180223C00` | destroy variant |
| +0x18 | `0x180223BF0` | destroy variant |
| +0x20 | `0x1801245B0` | **virtual destructor** (callback site in 2.2) |
| +0x28 | `0x180118650` | clone / copy |
| +0x30 | `0x180496898` | typeinfo pointer (`.data` RTTI slot) |
| +0x38 | `0x18022A7C4` | **sibling to FUN_18022a890** (−204 B, same lambda class) |

8-slot pattern + duplicate destructors + sibling at proc entry −0xCC = MSVC `std::function` SOO manager-function vtable.

### 2.4 FUN_18022bee0 init sequence

```c
FUN_18022bee0():                     // called from static-ctor / module init
  state = malloc(0x730);              // FUN_1803d6440(0x730)
  memset(state, 0, 0x730);
  init_result = FUN_180121e30(state);
  *DAT_1804f8ee8 = init_result;       // global state singleton

  // Caesar-encoded 42-byte key (local_298..):
  //   0xa2aaecef 0xf2ede9a3 0xeaf0edfd 0xdfde99e7 0x23dcd3d4 (+ zeros)
  // Decoded in-place by stateful XOR loop (same decoder shape as FUN_18022a890 §4)
  // → the DISPATCH KEY NAME under which FUN_18022a890 is registered

  // Critical-section guarded registration:
  TryEnterCriticalSection(state + 0x538);   // obfuscated IAT call 0xc4c4c4c4c4897cdc
  if acquired:
    if (state+0x584 == INT_MAX) { state+0x584 = INT_MAX-1; WakeByAddressAll(6); }
    copy decoded_key → *(state+0x450)
    LeaveCriticalSection(state + 0x538);    // obfuscated IAT call 0xc4c4c4c4c4897c9c

    // ★ The FUN_18022a890 install:
    local_238 = &DAT_180485b28;
    local_230 = FUN_18022a890;
    FUN_1801241f0(*state + 0x588, &local_238);
    // destroy local std::function if heap-escaped
  else:
    WakeByAddressAll(5);
    int3 trap
```

**So:** FUN_18022a890 is bound to a string key (Caesar-decoded) and installed into a dispatch table at `state + 0x588`. The registration happens at module init. At runtime, an incoming IPC message with that key triggers invocation.

## 3. `.data` xref at `0x180507a10` — handler array

Bytes @ 0x180507a08 (32 B, no XOR-C4):
```
32a72200 9c784b00  90a82200 88be2200  ac784b00 90be2200  e0be2200 78794b00
```
Four little-endian RVAs:
| Offset | RVA | VA | Note |
|---|---|---|---|
| 0x507a08 | 0x0022a732 | 0x18022a732 | sibling pre-handler (−350 B of FUN_18022a890) |
| 0x507a0c | 0x004b789c | 0x18048789c | associated .rdata/.data (key string?) |
| **0x507a10** | **0x0022a890** | **0x18022a890 FUN_18022a890** | **← our func** |
| 0x507a14 | 0x0022be88 | 0x18022be88 | adjacent helper |
| 0x507a18 | 0x004b78ac | 0x1804b78ac | associated data |
| 0x507a1c | 0x0022be90 | 0x18022be90 | pre-registrar fn |
| 0x507a20 | 0x0022bee0 | 0x18022bee0 **FUN_18022bee0** | ← its registrar |
| 0x507a24 | 0x004b7978 | 0x1804b7978 | associated data |

Pattern `(handler_RVA, data_RVA, handler_RVA, data_RVA, …)` fits **CFG `__guard_fids_table` + per-function flags** or a static (handler, key_string) registration array. Formal identification out of scope; follow-up: F197 refined .pdata + F19 CFG flag survey.

## 4. What FUN_18022a890 actually does — two branches

Entry: `if (*(int *)*param_1 == 0) { ... }` — gated on first dword of the pointed-to struct being zero. Inside:

### 4.1 Panic branch — malformed JSON

Triggered when `FUN_18022ce50(*(undefined8 *)((int *)*param_1 + 2), 0x7b) == 0`.
`0x7b` = ASCII `'{'`. FUN_18022ce50 is a string-search / char-finder — returns 0 when the opening brace is NOT found at the expected offset. Translation:

> **Trigger:** `*param_1[0] == 0` AND the pointed-to JSON buffer does NOT begin with `{`.

Sequence:
1. Load 144 bytes of Caesar-encoded bytes into stack buffer `local_1b8..local_129`:
   ```
   0x638fb0ad 0x7fa3afa1 0xadae96ac 0x77ada3a1 0xa270a7b5 0xccd0e19d
   0x0bd4d6e2 0xead6dae4 0x03d6d0dd 0xf31cc3d3 0x2b18c6c6 0xfad7f9cb
   0xc4ffcafb 0x3b17e212 0xff185354 0xf8c9e6f5 0xcaf1fd26 0xfcede9f4
   0xe3d439e2 0xf4e035e5 0xdfddeeda 0x1d132332 0x1d191223 0x2b1f2cca
   0x1b2cc11e 0x0400dd1d 0x09090433 0x0616d506 0x3e3fd13a 0xef353b09
   0x023935ff 0x2435313c  (dwords)
   0xf73a                 (word)
   0x80                   (byte)
   ```
2. Run a **position-dependent XOR decoder** (LAB_18022aa02..LAB_18022b5ed). Each output byte is `bVar3 + (bVar3 & mix) * -2 + offset + mix` ≡ `bVar3 XOR mix + offset` (since `x + y - 2*(x & y) = x XOR y`). Decoder is stateful over 2 loop-indices (`uVar6`, `uVar16`) and 1 output cursor (`uVar12`). Decodes into `local_1b8` in-place. Terminates when `uVar12 > 0x90` (144).
3. Enter inline **PEB walk + FNV-1a** resolver (LAB_18022b681):
   - Walk `PEB→Ldr→InLoadOrderModuleList` (`ProcessEnvironmentBlock + 0x18 + 0x10`).
   - For each module, scan its export name table.
   - **Seed `0x158423A9`, prime `0x01000193`, target hash `0xACC4F3B8`** — matches F51/F162 → **MessageBoxA**.
   - Call `MessageBoxA(NULL, decoded_buffer, NULL, 0x10)` where `0x10 = MB_ICONERROR | MB_OK`.
4. Walk modules again with **seed `0x4E81C8D2`, target hash `0xE97FCB37`** — matches F51/F162 → **ExitProcess**.
5. Call `ExitProcess(0)` — **exit code 0**.
6. `return;` (unreachable).

### 4.2 Dispatch branch — valid JSON

When the input parses as JSON object, FUN_18022a890 parses a `"type"` field and dispatches on its value. All field names are **stack-string immediates** (not .rdata) — matches F23's finding that Potassium hides Luau/field names as `mov qword [rsp+N], IMM64` constants.

Byte-cited stack constants in this branch:
| Immediate | ASCII (LE) | Role |
|---|---|---|
| `0x65707974` | `"type"` | JSON key |
| `0x6e656b6f74` | `"token"` | type value |
| `0x6e7572` | `"run"` | type value |
| `0x6769666e6f63` | `"config"` | type value |
| `0x61746164` | `"data"` | JSON payload key |

Two 64-bit **FNV-64 (or FNV-1a-64) field-hash constants** also loaded as immediates:
- `0xcb0af25fd8dffa05` (2 uses — likely hash of `"type"` or the parent key)
- `0xc20cccaa7a293be`  (2 uses — likely hash of `"data"`)

Dispatch logic:
```
parse(*param_1 + 8) via FUN_18021d3d0 → JsonValue
if jv["type"] == "token":  write payload under state+0x588 (via FUN_18022cce0 + state.DAT_1804f1118)
if jv["type"] == "run":    stash payload, broadcast via DAT_1804f1120 wake-handle
if jv["type"] == "config": write to global DAT_1804f8ee8+8
```

These are **three IPC command types**: token (auth update), run (script execution), config (settings update). This IS Potassium's **UI → runtime command dispatcher**. The loader.exe (external) ships commands as JSON to the injected runtime; FUN_18022a890 is one of several registered handlers.

## 5. Corrections to prior framing

- Earlier fork labeled FUN_18022a890 "anti-tamper panic (MessageBox + ExitProcess)". **Wrong** on the trigger — MessageBox+ExitProcess fires only on **malformed JSON**, not on any security check. There is no CRC, no `IsBeingDebugged`, no `NtQueryInformationProcess`, no module list walk in this proc's trigger — only `param_1[0]==0 && !has_brace`.
- MessageBox+ExitProcess chain in the panic path, however, is **confirmed** with concrete byte-cited hash immediates matching F51/F162.
- Exit code is **0** (passed as literal to ExitProcess), not an error code — because from the user's POV, this is a user-visible "something went wrong" popup, not an audit trail.

## 6. Phase C port implications

Nothing to port directly. This proc is one of many registered IPC handlers; the valuable primitives it exposes are:
1. **JSON field name immediates** — matches F23's KEY8 macro recipe. Keep Luau / Potassium-specific strings out of `.rdata`.
2. **std::function dispatch table at state+0x588** — if CorvusExec adopts a loader-to-runtime IPC channel, this is the clean pattern.
3. **Inline PEB-walk FNV-1a for user32 APIs at call sites** — same as the rest of Potassium. Every non-static-import API resolved on the spot, no plaintext IAT.
4. **MessageBoxA + ExitProcess** only ever used as "fatal parse error" — not for anti-tamper.

The "anti-tamper" scope question is thus **out-of-scope for this proc**. Real anti-tamper (if any) lives in: the IAT resolver in loader.exe (F173), the `.text` CRC check (none found by F68/F69 which ruled out VirtualQuery/NtMapView), and possibly the 36 PEB-walk sites (F51) where seeds like `MessageBoxA`/`ExitProcess` might also key debugger-detection or module-list walks.

## 7. Follow-up scopes

- **Decode the 144-byte Caesar message** (positional XOR decoder, sandbox simulation) to recover the exact panic string — useful for Google searches to pin down whether the string mirrors a known open-source IPC/JSON library's error message, which would further prove this proc came from a third-party vendored lib rather than being Potassium-authored.
- **Decode the 42-byte key at FUN_18022bee0** — the dispatch key under which this handler is registered. One of: `"error-notify"`, `"notify"`, `"fatal"`, `"panic"`, `"display"`, `"alert"` are plausible given the branch it executes.
- **CFG `__guard_fids_table` formal identification** at 0x180507a10 — sibling fork task.
- **FUN_180121e30**, **FUN_1801241f0**, **FUN_18022cce0** — the IPC dispatcher internals.

## 8. File manifest

- STATUS marker: `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F151-anti-tamper-panic-STATUS.md`
- Final (this file): `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F151-anti-tamper-panic.md`
- Binary closed.
