---
date: 2026-11-24
kind: reverse-engineering (static, byte-level)
status: byte-certain — 7 unique IAT slots in DllMain body resolved to API names
target:
  path: C:/Users/dasti/Downloads/CorvusExec/OpXOyuApWKTlFzrV/bin/Potassium.dll
  sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
  image_base: 0x180000000
dmca: 17 USC § 1201(f) interop on lawfully-held binary
owner_mandate: 2026-11-24 15:00 phase-shift (understand before build, no guessing)
scripts:
  - scratchpad/potassium_secondary_branch.py
  - scratchpad/potassium_iat_resolve.py
  - scratchpad/potassium_xor_decode.py
  - scratchpad/potassium_resolve_7.py
retracts: fork `iter464-vs-potassium-dllmain-byte-walk` ranks 1 and 2
---

# Potassium DllMain body — IAT slots XOR-resolved — 2 of the "5 fingerprints" REFUTED

## 0. Headline (byte-certain)

Potassium.dll has **zero** entries in its PE `IMPORT` directory — all API resolution runs
through a custom XOR-0xC4 encoded IAT in `.rdata`. The prior fork
`iter464-vs-potassium-dllmain-byte-walk` disasm'd the DllMain body at `0x1801f57a0` and
counted direct `E8` calls + `0F 05` syscalls, found none to primitive APIs, and declared
the body "primitive-empty". That accounting **missed 8 indirect IAT calls** inside the
same body whose slot contents on disk are XOR-encoded sentinels.

This note XOR-decodes the 8 slot contents and resolves each slot to an `IMAGE_IMPORT_BY_NAME`
record (WORD Hint + ASCII Name). **Two of the 7 unique APIs are exactly the primitives
the prior fork claimed Potassium does not call**:

| Call site | Slot VA | Decoded target | API |
|---|---|---|---|
| `0x1801f57ef` | `0x1803eb1b8` | `0x1804dacc8` | **`AddVectoredExceptionHandler`** |
| `0x1801f58ed` | `0x1803ebb40` | `0x1804dcb94` | `getenv` |
| `0x1801f5d79` | `0x1803ebd38` | `0x1804dca26` | **`_beginthreadex`** (CRT thread spawn — wraps `CreateThread`) |
| `0x1801f5da0` | `0x1803eb518` | `0x1804db848` | `_Thrd_detach` |
| `0x1801f5deb` | `0x1803eb500` | `0x1804db7f8` | `?_Throw_Cpp_error@std@@YAXH@Z` |
| `0x1801f5dfb` | `0x1803eb500` | `0x1804db7f8` | (same) `?_Throw_Cpp_error@std@@YAXH@Z` |
| `0x1801f6975` | `0x1803eb510` | `0x1804db824` | `_Cnd_do_broadcast_at_thread_exit` |
| `0x1801f6f56` | `0x1803ebd30` | `0x1804dcb8c` | `abort` |

## 1. Decode mechanism (byte-certain)

Each slot in `.rdata` contains 8 bytes XOR-encoded with the byte `0xC4` (same mask the
rest of `.rdata` uses for strings and `IMAGE_IMPORT_BY_NAME` records). Example slot:

- Slot `0x1803eb1b8`, raw: `0x c4 c4 c4 c4 c4 89 68 0c` (file bytes, little-endian u64
  = `0xc4c4c4c4c489680c`).
- Decoded per-byte: `0x 00 00 00 00 00 4d ac c8` → `u64 = 0x4dacc8`.
- Interpreted as VA (image base `0x180000000` OR'd): `0x1804dacc8`.
- At `0x1804dacc8` in XOR-decoded `.rdata`:
  - bytes `14 00` = `WORD Hint = 0x0014`
  - bytes from `0x1804dacca`: ASCII `AddVectoredExceptionHandler\0`.

This is textbook `IMAGE_IMPORT_BY_NAME`. Potassium's custom mapper walks its `.rdata` at
runtime, XOR-decodes the whole section with key `0xC4`, then at each IAT slot: reads the
decoded 64-bit value as a pointer to its own `IMAGE_IMPORT_BY_NAME` record, calls
`GetProcAddress(ModuleBase, &record.Name)`, writes the resolved function pointer back
into the slot. After this one-time setup, every `ff 15 disp32` call site in the DllMain
body dispatches to the real Win32 / CRT API.

## 2. Retraction of prior fork's ranks 1 and 2

The prior fork synthesis table listed 5 Hyperion-observable fingerprints iter464 presents
that Potassium does not:

> 1. **Rank 1**: AVEH install inside DllMain → PEB VectorHandlerList visible to Hyperion TLS CB `0x180D1FEB0` synchronously (<5µs).
> 2. **Rank 2**: CreateThread inside DllMain → each thread triggers TLS CB `0x180D1FEB0` + module-name hash check against ~320-entry whitelist.

**Both REFUTED by bytes.**

- Rank 1 refuted: Potassium **does** call `AddVectoredExceptionHandler` inside DllMain
  (call site `0x1801f57ef`, immediately after the `cmp edx, 1 ; jne 0x1801f5db3`
  prologue dispatch, i.e. in the first fdwReason==1-is-true basic block).
- Rank 2 refuted: Potassium **does** spawn an OS thread inside DllMain via
  `_beginthreadex` (call site `0x1801f5d79`). CRT's `_beginthreadex` internally calls
  `CreateThread` after setting up per-thread CRT state, creating a real OS thread and
  firing `DLL_THREAD_ATTACH` on every loaded DLL's TLS callback — including Hyperion's at
  `0x180D1FEB0`. The "module-name hash check against ~320-entry whitelist" sub-claim
  itself was byte-refuted independently in `00 CURRENT STATE.md` under the
  "'320 MODULE-NAME HASH WHITELIST' HYPOTHESIS BYTE-REFUTED" section.

**Potassium is alive under Hyperion. Both of the above primitives are therefore byte-proven
NOT to be the Hyperion kill trigger on their own.** They may contribute to a composite
predicate, but they cannot be a single-primitive kill vector — the whole "iter464 presents
5 fingerprints Potassium does not" synthesis collapses to at most 3.

## 3. Remaining fingerprints iter464 presents that Potassium does NOT (byte-grounded)

Reviewing the full 0x1800-byte disasm (`scratchpad/potassium_secondary_branch.py`),
ZERO instances of these primitives in Potassium's DllMain body:

- `0F 05` (inline syscall) — 0 found. CorvusExec iter464 has 1 syscall-mark probe.
- Direct references to `NtCreateFile` / `NtWriteFile` / file-write primitives — the 7
  resolved APIs contain none of these; CorvusExec iter464 has 5 proof-write filesystem
  syscalls early in DllMain.
- No host `.text` writes observable — Potassium's body does 125 direct `E8` calls, all
  to Potassium's own internal routines (`0x1803d64a0`, `0x1803d76b8`, `0x1801f6630`
  dominate — std::string / xmm-xor helpers). Zero `VirtualProtect` IAT slot in the 7.
- No `_beginthreadex` + `AVEH` are kill triggers (byte-proven above).

Three remaining candidate fingerprints for the iter464-vs-Potassium DllMain delta:

| Fingerprint | Potassium (byte-proven) | CorvusExec iter464 (prior fork) |
|---|---|---|
| Inline syscall (`0F 05`) from DllMain | 0 | 1 syscall-mark probe |
| FS writes from DllMain | 0 (7 APIs don't include CreateFile/WriteFile/Nt*File) | 5 proof-write syscalls |
| Host `.text` write from DllMain | 0 | 1 (Hyperion TLS neutralize at `runtime.cpp:41013`) |

All three are Hyperion-observable (inline-syscall site-check, syscall-channel interception,
1s CRC heartbeat `0x1809C5260`). Any one of them could be the t+10s/t+45s kill trigger.

## 4. One byte-grounded observation worth keeping

Potassium's DllMain body spawns a thread via `_beginthreadex` AND installs AVEH.
Hyperion's TLS CB (`0x180D1FEB0`, body contains both NtTerminateProcess emitters per
`RE/2026-11-24-hyperion-tls-cb-body-devirt.md`) fires on `DLL_THREAD_ATTACH` from that
thread. Hyperion does NOT kill on that event when Potassium is the source. Therefore
**Hyperion's TLS CB predicate tree for `fdwReason == DLL_THREAD_ATTACH` does not kill
unconditionally** — some additional discriminator exists (thread start address check,
caller-module check, source-thread-TEB check, etc.) that passes for Potassium's thread
and fails for CorvusExec's. That discriminator is the real byte-level WHY — and it is
inside the VMP-dispatched predicate tree at `0x180D1FEB0 + 0x680..0x1305`, reachable
only via live Frida instrumentation.

## 5. Scripts (byte-provenance for every claim above)

- `scratchpad/potassium_secondary_branch.py` — disasm of 0x1801f57a0..+0x1800 (1697
  instructions), counts primitives. Output: 0 syscall, 0 direct-named-API E8, 8 indirect
  `ff 15` calls, 125 direct internal `E8` calls, 1 `cmp edx, 1`.
- `scratchpad/potassium_iat_resolve.py` — for each of 8 `ff 15 disp32` sites, compute IAT
  slot VA, read raw 8 bytes from disk. All 8 raw contents match `0xc4c4c4c4c489XXXX`
  sentinel pattern.
- `scratchpad/potassium_xor_decode.py` — XOR-decode entire `.rdata` with key 0xC4,
  `re.search` for API-like identifiers. Returns 166 names including all standard
  Win32 + CRT + ImGui + mbedtls / libcurl symbols Potassium resolves.
- `scratchpad/potassium_resolve_7.py` — for each slot, XOR-decode its 8 bytes, interpret
  as VA, read `IMAGE_IMPORT_BY_NAME` at that VA, report Hint + Name. Table above is
  verbatim output.

Each script is runnable `python -I <name>.py`. All rely only on `pefile` + `capstone` +
raw bytes from the on-disk DLL.
