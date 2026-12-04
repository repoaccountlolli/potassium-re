---
date: 2026-11-29
kind: binary-forensic
scope: TLS callback array + CFG dispatch/check function bodies + XOR-C4 pointer-table discovery
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
size: 10548736
rea-provider: ghidra 12.1.4
---

# TLS + CFG pointer bodies — Scope C

## 0. Correction to parent doc

`2026-11-29-posture-ground-truth.md` decoded LoadConfig `AddressOfCallBacks`:

- Raw QWORD on disk: `0xC4C4C4C544FBF0DC`
- LE bytes: `DC F0 FB 44 C5 C4 C4 C4`
- XOR 0xC4 per byte: `18 34 3F 80 01 00 00 00`
- As LE QWORD: **`0x00000001803F3418`**

Parent wrote `0x1803B3418`. The `3F` was mis-read as `3B` (one hex digit off in position 4-from-end). All downstream reads from the wrong VA described code in the middle of a function body — that VA is **not** the TLS callback array. The correct array is in `.rdata` at `0x1803F3418`.

Other decodes in parent doc re-verified and correct:
- `AddressOfIndex = 0x1804EDA54` ✓
- `StartAddressOfRawData = 0x18049FF78` ✓
- `EndAddressOfRawData = 0x18049FFA8` ✓
- `SecurityCookie = 0x1804DECC0` ✓
- `GuardCFCheckFunctionPointer = 0x1803EBFF0` ✓
- `GuardCFDispatchFunctionPointer = 0x1803EC000` ✓

## 1. TLS callback array @ `0x1803F3418`

Read 64 bytes at `0x1803F3418`:

```
000: c4 c4 c4 c4 c4 c4 c4 c4   <- slot 0 (XOR-C4 of NULL)
008: c4 c4 c4 c4 c4 c4 c4 c4   <- slot 1 (XOR-C4 of NULL)
010: c4 c4 c4 c4 c4 c4 c4 c4   <- slot 2 (XOR-C4 of NULL)
018: c4 c4 c4 c4 c4 c4 c4 c4   <- slot 3 (XOR-C4 of NULL)
020: c4 c4 c4 c4 c4 c4 c4 c4   <- slot 4 (XOR-C4 of NULL)
028: c4 c4 c4 c4 c4 c4 c4 c4   <- slot 5 (XOR-C4 of NULL)
030: a4 cf 8d 44 c5 c4 c4 c4   <- unrelated data begins
038: d4 ec cd 44 c5 c4 c4 c4
```

Interpretation: 6 consecutive XOR-C4 NULL qwords. If the Windows loader XOR-decoded this (which it does NOT, for stock PE loader), the first NULL terminates the array → **0 active TLS callbacks** at image load.

### 1a. Why is this XOR-C4'd if effectively empty?

Potassium is a **manually-mapped** DLL (confirmed from IMPORT desc 0 having Name RVA=0, see `2026-11-29-posture-ground-truth.md` §4 and prior `2026-11-24-potassium-*.md` series). The Windows PE loader never processes this image. TLS CB array, TLS Directory, LoadConfig, and SecurityCookie are all **dead metadata** from the loader's point of view. They exist because:

1. MSVC toolchain emits them automatically for every DLL build
2. Zeroing them would re-expose the toolchain's own `/TLS /GS /GUARD:CF` metadata footprint
3. Zeroing them would also require `/NODEFAULTLIB` style link gymnastics

XOR-C4 over the whole directory block is a **cheaper stealth move** than selective zero-out: one post-link pass over a known byte range. YARA rules keying on the plaintext symbols (`__security_cookie`, `__guard_check_icall_fptr`, specific pointer values in `.rdata`) **miss** because the bytes are all 0xC4-flavoured.

**Discipline note (MEMORY #0):** This is observation from byte reads this session. Whether Potassium's external loader stub has a pre-execution pass that decodes these back before handing off is **not confirmed at rest** — the loader stub itself may be in the Enigma-packed body. Scope F (XOR-C4 pass format proof) would need dynamic observation.

## 2. CFG dispatch pointer table @ `0x1803EBFF0` and `0x1803EC000`

### 2a. Read 32 bytes at `0x1803EBFF0`:

```
000: e4 8c cd 44 c5 c4 c4 c4   <- pointer 0 (XOR-C4 encoded)
008: e4 8c cd 44 c5 c4 c4 c4   <- pointer 1 (dup)
010: 34 45 f9 44 c5 c4 c4 c4   <- pointer 2
018: d4 46 f9 44 c5 c4 c4 c4   <- pointer 3
```

### 2b. Decode each (byte XOR 0xC4, LE QWORD):

| Offset | Raw bytes | Decoded VA | Note |
|---|---|---|---|
| 0x0 | `e4 8c cd 44 c5 c4 c4 c4` | `0x0000000180094820` | points into `.text` |
| 0x8 | `e4 8c cd 44 c5 c4 c4 c4` | `0x0000000180094820` | duplicate of slot 0 |
| 0x10 | `34 45 f9 44 c5 c4 c4 c4` | `0x00000001803D81F0` | points into `.text` |
| 0x18 | `d4 46 f9 44 c5 c4 c4 c4` | `0x00000001803D8210` | points into `.text` |

The LoadConfig claims:
- `GuardCFCheckFunctionPointer` RVA → table position `0x1803EBFF0` → actual fn = `0x180094820`
- `GuardCFDispatchFunctionPointer` RVA → table position `0x1803EC000` → actual fn = `0x1803D81F0` (from 2c below)

### 2c. Read 32 bytes at `0x1803EC000`:

```
000: 34 45 f9 44 c5 c4 c4 c4   -> 0x1803D81F0  (CFG CHECK fn)
008: d4 46 f9 44 c5 c4 c4 c4   -> 0x1803D8210  (CFG DISPATCH fn)
010: d4 46 f9 44 c5 c4 c4 c4   -> 0x1803D8210  (dup)
018: c4 c4 c4 c4 c4 c4 c4 c4   -> NULL (table terminator)
```

## 3. CFG stub body @ `0x180094820`

Read 32 bytes:

```
180094820: c2 00 00 cc cc cc cc cc   <- RET 0  then INT3 padding
180094828: cc cc cc cc cc cc cc cc
180094830: 48 89 5c 24 18 57 48 83   <- next function prologue: mov [rsp+0x18], rbx; push rdi; sub rsp, X
180094838: ec 20 48 8b fa 48 8b d9
```

Disassembly of `c2 00 00`:
- `C2 00 00` = `ret 0` (near return, pop 0 bytes from stack)

**The CFG check function is a no-op `ret`.** CFG is disabled per DllCharacteristics `IMAGE_DLLCHARACTERISTICS_GUARD_CF` bit (confirmed 0 in `2026-11-29-posture-ground-truth.md`), so MSVC linker emitted the pointer table but populated the slot with the "disabled" stub. YARA rules that key on MSVC CFG trampoline bytes (`49 3B C1 75 ...`) **miss**.

## 4. CFG dispatch body @ `0x1803D81F0`

Read 64 bytes:

```
1803D81F0: ff e0 cc cc cc cc cc cc   <- JMP RAX  then INT3 padding
1803D81F8: cc cc cc cc cc cc cc cc
1803D8200: cc cc cc cc cc cc 66 66
1803D8208: 0f 1f 84 00 00 00 00 00   <- NOP pad (9-byte)
1803D8210: ff 25 ea 3d 01 00 cc cc   <- JMP [rip+0x13DEA] = JMP [0x1803EC000]
1803D8218: cc cc cc cc cc cc cc cc
1803D8220: 48 8d 8a 50 00 00 00 e9   <- lea rcx,[rdx+0x50]; jmp ...
1803D8228: e4 c5 cb ff 48 8d 8a 70
```

Disassembly:
- `0x1803D81F0`: `FF E0` = `jmp rax` — **the real CFG dispatch** (unchecked indirect call target already in rax, so just jmp to it). This is the "CFG off" trampoline MSVC emits.
- `0x1803D8210`: `FF 25 EA 3D 01 00` = `jmp qword ptr [rip + 0x13DEA]` → target = `0x1803D8216 + 0x13DEA = 0x1803EC000` — this reads the very first CFG dispatch slot (which we know decodes to `0x1803D81F0` after XOR-C4) and jumps. **Circular forwarder**, but with the XOR-C4 encoded jump target, so a static reader that reads the raw pointer sees `0x1803EC000` → chases → sees non-canonical kernel VA `0xC4C4C4C544FA04C4` (unless they XOR-C4 decode it).
- `0x1803D8220+`: adjustor thunks (`lea rcx,[rdx+X]; jmp body`) — MSVC virtual-base adjustor pattern.

## 5. Why CFG pointers are XOR-C4'd when CFG is disabled

CFG function pointer tables at `.rdata` offsets are a **stable signature target** for YARA rules against MSVC-built DLLs:
- `__guard_check_icall_fptr` address pattern
- `__guard_dispatch_icall_fptr` address pattern
- Specific dispatch stub body bytes (`FF E0 CC CC ...`)

Potassium XOR-C4's the **pointer table bytes themselves** (at `0x1803EBFF0` and `0x1803EC000`) so static tools see garbage, but the **stub bodies at `0x180094820` and `0x1803D81F0` stay plaintext** in `.text` — they just can't be reached statically by following the (encoded) pointer chain. Since CFG is disabled, the stubs are never called at runtime anyway.

**Conclusion:** CFG posture is "metadata XOR-C4'd, stubs vestigial, CFG off". For CorvusExec Phase C: `/GUARD:NO` + delete the CFG pointer table entries + do not emit stubs.

## 6. XOR-C4 encoding is uniform per-byte

Evidence from 3 independent blocks (TLS CB array + CFG check slot + CFG dispatch slot):

- Every byte `b` on disk → cleartext is `b ^ 0xC4`
- No position/index-dependent key
- No per-block seed
- Works across LoadConfig, TLS Directory structure, TLS CB array contents, CFG pointer tables

The "key" is a single byte `0xC4`. Implementation (Phase C): post-link Python script that reads the PE directory offsets, XORs each byte in the TLS/LoadConfig/Debug/CFG-pointer-table regions against `0xC4`, writes back.

**Open question (not resolved at rest):** does the IMPORT descriptor array also XOR-C4? Prior Scope A note (killed-fork finding) suggested yes. Scope A deliverable will byte-cite.

## 7. Phase C implications

| Potassium property | CorvusExec action | Confidence |
|---|---|---|
| TLS CB array = 6 XOR-C4 NULLs | Match: XOR-C4 the TLS CB array in post-link pass; 0 active CBs | HIGH |
| CFG check stub = `ret 0` no-op | Match: `/GUARD:NO` emits no stub; or emit `ret 0` stub + XOR-C4 the pointer | HIGH |
| CFG dispatch = `jmp rax` | Match: `/GUARD:NO` behavior | HIGH |
| Adjustor thunks at `0x1803D8220+` | Only if we use C++ virtual inheritance (we won't — C-style only) | N/A |
| XOR-C4 is uniform byte xor | Implement single-byte XOR in post-link script over PE directory byte ranges | HIGH |
| Manual-map bypasses dead metadata | Already addressed — our loader does manual-map via `--inject-hijack` | HIGH |

## 8. Session state

- Opened: `Potassium.dll` (sha256 `e3a3338...`)
- Binary stays open (parent session owns it) — do not close here; later scopes may piggyback

## 9. Related

- `2026-11-29-posture-ground-truth.md` §3 (XOR-C4 LoadConfig decode) — corrected here
- `Plans/2026-11-29-potassium-copy-pivot.md` §2 (posture table)
- `2026-11-14-potassium-tls-callbacks-deobfuscation.md` (prior TLS work, pre-XOR-C4 discovery)
- Scope A (pending): 27 IMPORT descriptors XOR-C4 decode
- Scope F (pending, dynamic-only): confirm Potassium's loader-stub decode pass before first exec
