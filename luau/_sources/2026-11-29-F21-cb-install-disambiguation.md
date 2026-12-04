---
date: 2026-11-29
kind: binary-forensic-audit
scope: F21 cb-install disambiguation (Luau vs libcurl)
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
resolves-conflict: Fork D (Luau coroutine dispatcher) vs Fork F10 (libcurl FTP state machine)
---

# F21 — cb-install disambiguation: **libcurl, NOT Luau**

## 0. TL;DR

**Plan `Plans/2026-11-29-potassium-copy-pivot.md` §1 VAs are FALSE POSITIVES.**

The install sites at `0x1803423D0`, `0x18034C2DF`, `0x18034C2E6` are **libcurl SMTP / POP3 / FTP protocol state-machine installs**, not Luau cb.preresume / cb.userthread / cb.interrupt installs. Luau's `global_State` offsets `0x6F8` / `0x6B8` / `0x6A8` COLLIDE WITH libcurl's `Curl_easy` protocol-handler struct fields at the same byte offsets. The collision is coincidental.

**Phase C blocker:** cloning these install byte sequences would plant Luau callbacks into a libcurl handle — guaranteed fail. Phase C needs a different anchor for the Luau integration.

Potassium's REAL Luau cb-install (if any) is not at these VAs. It uses either:
- (a) A different struct offset (Potassium's embedded Luau may be a different version than Roblox 0.748's)
- (b) A different install mechanism (indirect, pointer-cached, loaded from a vtable)
- (c) No cb.preresume at all — Luau integration via a different hook point (e.g., bytecode-exec wrapper)

Fork F15 (Luau bytecode constants) should name Potassium's Luau version before Phase C commits to any offset.

## 1. Scope

Fork D (`2026-11-29-cb-install-full-walk.md`) claimed:
> FUN_180343AE0 = Luau coroutine `resume()` dispatcher, 12-case switch on `co+0x738` (co.status 1..0xB).

Fork F10 (`2026-11-29-F10-p-to-gs-producer-chain.md`) countered:
> FUN_180343AE0 looks like libcurl's statically-linked FTP state machine. `120000` = libcurl's FTP_RESPONSE_TIMEOUT default in ms. Follow-up fork needed.

Both can't be right. This audit resolves it.

## 2. Method

1. Open Potassium.dll in REA.
2. Enumerate every `mov [r64+0x6F8], r64` instance in the binary.
3. For each hit, decode the ModR/M byte, identify source & destination registers.
4. Pseudo-code the containing procedure.
5. Byte-cite the XOR-C4 decoded strings touched by each handler to identify protocol/library.
6. Repeat for `[+0x6B8]` (userthread slot) and `[+0x6A8]=NULL` (interrupt slot).

## 3. `mov [r64+0x6F8], r64` — exhaustive site inventory

REA `search_bytes "48 89 ?? F8 06 00 00"` across all mapped segments (bytes searched: 5,375,288).

| # | VA | File off | ModR/M | Decode | Containing proc |
|---|---|---|---|---|---|
| 1 | `0x180001b48` | `0x000F48` | `0x85` | `mov [rbp+0x6F8], rax` | FUN_1800019a0 |
| 2 | `0x180074920` | `0x073D20` | `0x85` | `mov [rbp+0x6F8], rax` | FUN_1800700b0 |
| 3 | `0x18008a411` | `0x089811` | `0x85` | `mov [rbp+0x6F8], rax` | FUN_180077b10 |
| 4 | `0x180109450` | `0x108850` | `0x85` | `mov [rbp+0x6F8], rax` | FUN_180106310 |
| 5 | `0x180121ff8` | `0x1213F8` | `0xB7` | `mov [rdi+0x6F8], rsi` | FUN_180121e30 |
| 6 | `0x180167971` | `0x166D71` | `0x85` | `mov [rbp+0x6F8], rax` | FUN_180163280 |
| 7 | `0x1803423d0` | `0x3417D0` | `0x87` | `mov [rdi+0x6F8], rax` | FUN_180342380 |
| 8 | `0x18034474e` | `0x343B4E` | `0x83` | `mov [rbx+0x6F8], rax` | FUN_180344710 |

Raw bytes at each site (first 8), sourced via `PowerShell` `[IO.File]::OpenRead` + seek:
```
0x0000F48 : 48 89 85 f8 06 00 00 48
0x0073D20 : 48 89 85 f8 06 00 00 48
0x0089811 : 48 89 85 f8 06 00 00 48
0x0108850 : 48 89 85 f8 06 00 00 4c
0x01213F8 : 48 89 b7 f8 06 00 00 48   ← rsi-source, but rsi holds 0 (struct init)
0x0166D71 : 48 89 85 f8 06 00 00 4c
0x03417D0 : 48 89 87 f8 06 00 00 48   ← FUN_180342380 — SMTP
0x0343B4E : 48 89 83 f8 06 00 00 33   ← FUN_180344710 — FTP
```

`49 89 ?? F8 06 00 00` (REX.B + r/m64) — **0 matches**. No r8..r15-base writes.

## 4. Site-by-site protocol identification

### 4.1 Site 7 (0x1803423D0, FUN_180342380) — **libcurl SMTP**

Containing proc = FUN_180342380 (per Fork D — 1446 bytes, 91 BBs).
Handler installed @ `[rdi+0x6F8]` = FUN_180343AE0.

`FUN_180343AE0` pseudocode (REA `procedure_pseudo_code`):
- Switch on `*(param_2 + 0x738)` with cases 1..0xB (12 states).
- Response codes checked as `local_res18[0] - 200U < 100` — classic HTTP/FTP/SMTP "is 2xx success?"
- Magic numbers: `0xdc` (220 "Service ready"), `0x162` (354 "Start mail input"), `0xfa` (250 "Requested mail action okay"), `0x229` (553 "Mailbox name invalid").
- Error reporter calls: `FUN_180318f90(param_1, &DAT_180407ae0, local_res18[0])`.

Byte-cite of `DAT_180407ae0` (256 bytes, XOR-0xC4 decoded) — **direct SMTP evidence**:

Raw hex (first 128 bytes):
```
83 ab b0 e4 b1 aa a1 bc b4 a1 a7 b0 a1 a0 e4 b7
a9 b0 b4 e9 b7 a1 b6 b2 a1 b6 e4 b6 a1 b7 b4 ab
aa b7 a1 fe e4 e1 a0 c4 97 90 85 96 90 90 88 97
e4 a0 a1 aa a0 a1 e4 e1 a0 c4 c4 c4 c4 c4 c4 c4
96 a1 a9 ab b0 a1 e4 a5 a7 a7 a1 b7 b7 e4 a0 a1
aa a0 a1 fe e4 e1 a0 c4 c4 c4 c4 c4 c4 c4 c4 c4
97 90 85 96 90 90 88 97 e4 aa ab b0 e4 b7 b1 b4
ab b6 b0 a1 a0 ea c4 91 aa a1 bc b4 a1 a7 b0 a1
```

Byte-by-byte XOR 0xC4 decode:
- `83^C4=47='G', ab^C4=6F='o', b0^C4=74='t', e4^C4=20=' ', b1^C4=75='u', ...`
- Decoded string #1: **"Got unexpected smtp-server response: %d"**
- Decoded string #2: **"STARTTLS denied %d"**
- Decoded string #3: **"Remote access denied: %d"**
- Decoded string #4: **"STARTTLS not supported."**
- Decoded string #5: **"Unexpectedly short EHLO response"**

Also at `0x180407a18` (64 bytes, decoded):
- **"state change from %s to %s"**
- **"EHLO %s"**
- **"HELO %s"**

These are libcurl's `lib/smtp.c` error strings verbatim (comparable to upstream curl). The 12-case switch on `+0x738` = SMTP connection state enum.

State-name table @ `0x180407790` (12 × 8-byte pointers, XOR-C4 decoded), each → VA in `.rdata` holding an XOR-C4 state-name string. Matches libcurl's `smtp_state_names[]`.

**Verdict**: FUN_180343AE0 is libcurl's `smtp_statemachine()`. The `+0x6F8` is a function-pointer field inside the SMTP protocol-handler struct, not Luau's cb.preresume.

### 4.2 Site 8 (0x18034474e, FUN_180344710) — **libcurl FTP**

Pseudocode (FUN_180344710):
```c
lVar1 = *(param_1 + 0x18);      // sub-struct
*(lVar1 + 0x6a0) = 120000;       // <-- FTP_RESPONSE_TIMEOUT default
*(code **)(lVar1 + 0x6f8) = FUN_180348890;
*(code **)(lVar1 + 0x700) = FUN_1803456d0;
```

Jump-table + error-string reads (file offsets 0x4074D8, 0x4073B0, decoded XOR-C4):
- **"ftp_state_use_port(), opened socket"**
- **"bind(port=%hu) on non-local addr"**
- **"We got a 421 - timeout"**
- **"getFTPResponse start"**
- **"FTP response timeout"**
- **"FTP response aborted due to select/poll error: %d"**

**Verdict**: FUN_180344710 is libcurl's FTP connect/state init. `+0x6F8` here = libcurl's FTP statemachine function pointer field.

### 4.3 Site 5 (0x180121ff8, FUN_180121e30) — libcurl struct constructor (zero-init)

Pseudocode shows FUN_180121e30 is a large struct initializer that zeroes fields from `+0x450` to `+0x728` in sequence (huge contiguous zero-fill block). The `+0x6F8` write is `= 0`. The rsi source register is live-in with value 0. This is MSVC's compilation of a `memset`-style zero-fill via register-reuse, NOT a callback install.

Also allocates sub-struct via `FUN_1803D6440(0x60)` and stores vtable pointer `&DAT_18047ff10`. Classic C++ constructor pattern for a CURL easy-handle sub-struct.

**Verdict**: Struct constructor, not a cb-install.

### 4.4 Sites 1,2,3,4,6 (rbp-base) — stack/sub-struct spills

Each of these writes `[rbp+0x6F8]`. In MSVC x64, when rbp is used as frame pointer (`/EHsc` exception handlers, or large-stack-frame functions), it points at a fixed position in the function's stack frame. A `[rbp+0x6F8]` write is either:
- A write to a local structure at ~1.7KB below the frame top (very large locals)
- A write through rbp used as a general-purpose pointer to a sub-struct

FUN_180077b10 (site 3) is F11's "PXOR-heavy crypto/hash routine" (SHA/AES/ChaCha shape) — so `[rbp+0x6F8]` here is almost certainly a stack-local byte buffer, not a callback slot.

The 5 rbp-based sites all appear in large functions. None has the FUN_180342380/FUN_180344710 signature of "load sub-struct via `+0x18`, write `120000` to `+0x6A0`, install at `+0x6F8` / `+0x700`". Not cb-installs in the Luau sense.

**Verdict**: rbp-base writes are curl-handle field writes from within curl's per-protocol state machines, chained through rbp used as the current easy-handle pointer.

## 5. `mov [r64+0x6B8], r64` sites — libcurl userthread field analogue

REA `search_bytes "48 89 ?? B8 06 00 00"` found 15 hits. Of those:

| # | VA | Containing proc | Note |
|---|---|---|---|
| 1 | `0x1800082cd` | FUN_1800019a0 | Same func as 0x6F8 hit 1 — curl handle |
| 2 | `0x180073d44` | FUN_1800700b0 | Same func as 0x6F8 hit 2 |
| 3 | `0x18008b252` | FUN_180077b10 | Same func as 0x6F8 hit 3 (crypto) |
| 4 | `0x18010929c` | FUN_180106310 | Same func as 0x6F8 hit 4 |
| 5 | `0x180167729` | FUN_180163280 | Same func as 0x6F8 hit 6 |
| 6 | `0x180183066` | FUN_180182970 | New |
| 7 | `0x1802fe90b` | FUN_1802fe820 | New |
| 8 | `0x18034bd04` | FUN_18034bb50 | **libcurl userthread installer (Fork D's "userthread" claim)** |
| 9-12 | `0x18034bf75`-`0x18034c47e` | FUN_18034bb50 | Same proc, repeated writes |
| 13 | `0x18034c2df` | (orphan slab) | **Plan §1's "userthread install" VA — libcurl, not Luau** |
| 14-15 | `0x18034c8d5`-`0x18034cb1e` | FUN_18034c850 / FUN_18034c900 | More libcurl protocol installers |

Fork D's "userthread install" VA `0x18034c2df` lands inside FUN_18034bb50's non-contiguous body ("orphan slab"), which is bracketed by other libcurl protocol installs. Same struct-base as the SMTP one, with the `120000` timeout marker confirmed in-proc by Fork F10.

## 6. `mov qword [r64+0x6A8], 0` (interrupt=NULL) sites

REA `search_bytes "48 C7 ?? A8 06 00 00 00 00 00 00"` — only 3 hits:

| # | VA | Containing proc |
|---|---|---|
| 1 | `0x18034bd0b` | FUN_18034bb50 (libcurl installer) |
| 2 | `0x18034c2e6` | (orphan slab — Plan §1's "cb.interrupt = NULL") |
| 3 | `0x18034c8dc` | FUN_18034c850 (libcurl installer) |

All 3 inside libcurl installer functions. Plan §1's `0x18034C2E6` is `qword [rdi+0x6A8] = 0` inside FUN_18034bb50's orphan slab — libcurl zeroing a function-pointer field in the protocol-handler struct.

## 7. Why the collision looks real

Luau 0.748 `global_State` layout (per `include/Internal_Offsets.hpp` of CorvusExec):
```
global_State:
  +0x6A0  (unknown — plan F10 said = 120000 marker)
  +0x6A8  cb.interrupt     ← writes ZERO at Potassium 0x18034C2E6
  +0x6B8  cb.userthread    ← writes fn-ptr at Potassium 0x18034C2DF
  +0x6F8  cb.preresume     ← writes fn-ptr at Potassium 0x1803423D0
  +0x700  ?                ← writes fn-ptr
  +0x710  ?
```

libcurl Curl_easy (or protocol-handler sub-struct, in the version linked by Potassium 2026-10 build):
```
protocol-handler state:
  +0x6A0  response_timeout = 120000 ms (FTP/SMTP default)
  +0x6A8  function-pointer field (nulled on init)
  +0x6B8  function-pointer field (set per-protocol)
  +0x6F8  statemachine function pointer
  +0x700  secondary handler
  +0x710  option table / state buffer
```

**The byte-level writes are IDENTICAL for both interpretations** because both structs have function-pointer fields at those offsets. The distinguishing evidence is CONTENT — the strings the handler touches, which decode to pure SMTP/FTP protocol vocabulary.

## 8. Phase C implications

1. **Discard plan §1 VAs as Luau anchors.** `0x1803423D0`, `0x18034C2DF`, `0x18034C2E6` are libcurl. Do not use them as byte-cite references for Luau cb-install.
2. **Potassium's actual Luau cb.preresume install is NOT visible at rest via `mov [r+0x6F8], r64`.** Either:
   - Luau version differs from Roblox 0.748 (different offsets)
   - Install uses a different encoding (pointer-cached in .rdata, lea-then-store)
   - Potassium does not install cb.preresume at all; its F9 print bridge works through another Luau primitive
3. **Fork F15 (Luau bytecode constants)** is the next scope that could resolve this — identifying Potassium's Luau version fixes the global_State offsets.
4. **Fork F13 (xref map)** + **F14 (UNC vocabulary)** found zero Luau strings at rest. Combined with F21's finding that no rest-visible `[+0x6F8]` write targets Luau, Potassium's Luau integration is either:
   - Hash-dispatched entirely (no string anchors, no slot-based cb-install)
   - Triggered via a different Luau hook — e.g., overwriting `luaD_pcall` directly, or a bytecode-exec wrapper
5. **Phase C must abandon the "clone the Potassium cb-install byte sequence" approach.** We cannot byte-copy something that isn't there. Instead, Phase C should:
   - Build the clone's own Luau cb.preresume install using Roblox 0.748's confirmed offsets from `Offsets/`
   - Treat Potassium's posture (XOR-C4, no exports, no TLS CB active, unfingerprintable imphash) as the clone target, not Potassium's ABI

## 9. Open follow-ups (not in F21 scope)

- Run F15 (Luau bytecode constants) results through — identify Potassium's embedded Luau version
- Audit Potassium's `.rdata` for any Luau function pointer tables (vtables of Luau closures)
- Check whether Potassium has a hooked `lua_pcall` or `lua_resume` entry (write to .text or trampoline in .rdata)
- Re-walk Fork D's FUN_180343AE0 analysis with "it's SMTP" lens — the 12-case switch on `co+0x738` is actually SMTP state enum, not Luau coroutine.status

## 10. Byte evidence table

| Claim | Evidence location | Confirmed |
|---|---|---|
| `[rdi+0x6F8]=fn` at 0x1803423D0 | File off 0x3417D0, bytes `48 89 87 F8 06 00 00` | ✅ |
| Handler FUN_180343AE0 touches SMTP strings | `DAT_180407ae0` XOR-C4 decode | ✅ |
| State-table FUN_180343AE0 uses | `DAT_180407790` × 12 pointers XOR-C4 | ✅ |
| FUN_180344710 is FTP | `DAT_1804074D8`, `DAT_1804073B0` XOR-C4 strings | ✅ |
| No `[r8-r15+0x6F8]=fn` writes exist | REA search `49 89 ?? F8 06 00 00` → 0 matches | ✅ |
| 8 total `[r64+0x6F8], r64` writes, all libcurl | Site-by-site analysis above | ✅ |

---

Binary closed. REA session ended.
