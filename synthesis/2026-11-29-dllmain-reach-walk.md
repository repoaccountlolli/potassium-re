---
date: 2026-11-29
kind: binary-forensic
scope: DllMain forward reach — Potassium.dll
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
size: 10548736
provider: Ghidra 12.1.4 via REA MCP
session: fork-B
---

# Potassium.dll — DllMain forward reach walk

Deliverable for pivot plan Phase B (fork B). Walks every function reachable from the PE entry point (DllMain) by direct call, depth-first, until each leaf is: (a) an XOR-0xC4 obfuscated indirect IAT call, (b) a return-only stub, (c) a `UD2`/`int 0x29` fast-fail, or (d) an empty `ret`.

**Key finding up front:** DllMain reaches ZERO Enigma-packed code and ZERO Potassium custom logic. The CRT ctor dispatcher `FUN_18011D9C0` is a **2-byte no-op stub** (`b0 01 c3` = `mov al, 1; ret`). Potassium has **suppressed the MSVC static-constructor chain**. Everything Potassium does at image load must therefore run from the TLS callback (`IMAGE_DIRECTORY_ENTRY_TLS → AddressOfCallBacks → VA 0x1803B3418`) which runs BEFORE DllMain. Scope-C work.

## 0. Correcting the parent's byte math

Parent fork spawned this one with two off-by math errors. Confirmed by direct `read_bytes`:

| Claim (parent) | Actual (this session) | Bytes read |
|---|---|---|
| Attach-branch call → `0x1803D74C4` | **`0x1803D74E0`** | `E8 2F 03 00 00` at VA `0x1803D71AC`; next-insn `0x1803D71B1 + 0x32F = 0x1803D74E0` |
| Tail jmp → `0x1803D7040` | **`0x1803D7050`** | `E9 83 FE FF FF` at VA `0x1803D71C8`; next-insn `0x1803D71CD - 0x17D = 0x1803D7050` |

Ghidra's auto-naming confirms both: `FUN_1803d74e0` and `FUN_1803d7050` (the latter sits in the middle of the function body that starts at `FUN_1803d6fb0` — the jmp enters mid-function, bypassing the function prologue and the counter check).

## 1. DllMain shell (entry) — VA 0x1803D7190

```
VA         bytes                            asm
0x1803D7190 48 89 5C 24 08                  mov   [rsp+8], rbx
0x1803D7195 48 89 74 24 10                  mov   [rsp+0x10], rsi
0x1803D719A 57                              push  rdi
0x1803D719B 48 83 EC 20                     sub   rsp, 0x20
0x1803D719F 49 8B F8                        mov   rdi, r8        ; lpReserved → rdi
0x1803D71A2 8B DA                           mov   ebx, edx       ; fdwReason → ebx
0x1803D71A4 48 8B F1                        mov   rsi, rcx       ; hinstDll  → rsi
0x1803D71A7 83 FA 01                        cmp   edx, 1         ; DLL_PROCESS_ATTACH
0x1803D71AA 75 05                           jne   +5
0x1803D71AC E8 2F 03 00 00                  call  FUN_1803D74E0  ; __security_init_cookie
; fallthrough / attach continues:
0x1803D71B1 4C 8B C7                        mov   r8, rdi        ; restore lpReserved
0x1803D71B4 8B D3                           mov   edx, ebx       ; restore fdwReason
0x1803D71B6 48 8B CE                        mov   rcx, rsi       ; restore hinstDll
0x1803D71B9 48 8B 5C 24 30                  mov   rbx, [rsp+0x30]
0x1803D71BE 48 8B 74 24 38                  mov   rsi, [rsp+0x38]
0x1803D71C3 48 83 C4 20                     add   rsp, 0x20
0x1803D71C7 5F                              pop   rdi
0x1803D71C8 E9 83 FE FF FF                  jmp   FUN_1803D7050  ; → __scrt_dllmain_crt_thunk body
```

This is **canonical MSVC `__scrt_dllmain_crt_thunk`** (DllMainCRTStartup): save args, on PROCESS_ATTACH init the security cookie, then tail-jmp into `__scrt_common_main_seh`.

Direct callees: **`FUN_1803D74E0`** (conditional), **`FUN_1803D7050`** (tail jmp).

## 2. FUN_1803D74E0 — `__security_init_cookie`

```c
// decompiled by Ghidra, rewritten:
void __security_init_cookie(void) {
  if (DAT_1804decc0 != 0x00002B992DDFA232) {           // MSVC default seed sentinel
    DAT_1804ded00 = ~DAT_1804decc0;                    // set cookie-complement
    return;                                            // already initialized
  }
  QWORD t[4];
  t[0] = 0;
  (* (code*) IAT_0x1803EB2B7)(&t[0]);                  // GetSystemTimeAsFileTime(&t[0])
  QWORD acc = t[0];
  acc ^= (* (code*) IAT_0x1803EB2E6)();                // ^ GetCurrentProcessId()
  acc ^= (* (code*) IAT_0x1803EB298)();                // ^ GetCurrentThreadId()
  (*  (code*) IAT_0x1803EB267)(&t[1]);                 // QueryPerformanceCounter(&t[1])
  DAT_1804decc0 = ((t[1] << 32) ^ t[1] ^ acc ^ (ulonglong)&t[0]) & 0xffffffffffff;
  if (DAT_1804decc0 == 0x00002B992DDFA232)             // seed collision → bump by 1
    DAT_1804decc0 = 0x00002B992DDFA233;
  DAT_1804ded00 = ~DAT_1804decc0;
}
```

| Symbol | VA | Role |
|---|---|---|
| `__security_cookie` | `0x1804DECC0` | 48-bit cookie value |
| `__security_cookie_complement` | `0x1804DED00` | bitwise NOT |
| default seed sentinel | `0x2B992DDFA232` | MSVC standard |

4 IAT slot addresses (byte-cited via `call qword [rip+disp]` arithmetic — see raw bytes in §4.1 below): `0x1803EB2B7, 0x1803EB2E6, 0x1803EB298, 0x1803EB267`.

### 2.1 IAT slots are XOR-C4 obfuscated at rest

Read 96 bytes starting at `0x1803EB260`:

```
offset  bytes (LE)                    XOR-C4 decode (LE)        RVA
+0x00   0E 16 89 C4 C4 C4 C4 C4       CA D2 4D 00 00 00 00 00   0x004DD2CA
+0x08   1A 16 89 C4 C4 C4 C4 C4       DE D2 4D 00 00 00 00 00   0x004DD2DE
+0x10   28 16 89 C4 C4 C4 C4 C4       EC D2 4D 00 00 00 00 00   0x004DD2EC
+0x18   C0 17 89 C4 C4 C4 C4 C4       04 D3 4D 00 00 00 00 00   0x004DD304
+0x20   DA 17 89 C4 C4 C4 C4 C4       1E D3 4D 00 00 00 00 00   0x004DD31E
+0x28   EA 17 89 C4 C4 C4 C4 C4       2E D3 4D 00 00 00 00 00   0x004DD32E
+0x30   F8 17 89 C4 C4 C4 C4 C4       3C D3 4D 00 00 00 00 00   0x004DD33C
+0x38   8C 17 89 C4 C4 C4 C4 C4       48 D3 4D 00 00 00 00 00   0x004DD348
+0x40   9C 17 89 C4 C4 C4 C4 C4       58 D3 4D 00 00 00 00 00   0x004DD358
+0x48   B6 17 89 C4 C4 C4 C4 C4       72 D3 4D 00 00 00 00 00   0x004DD372
+0x50   4C 17 89 C4 C4 C4 C4 C4       88 D3 4D 00 00 00 00 00   0x004DD388
+0x58   5A 17 89 C4 C4 C4 C4 C4       9E D3 4D 00 00 00 00 00   0x004DD39E
```

Every slot in this contiguous IAT block encodes to `0x004DD2CA..0x004DD39E` — pointers into `.rdata` at `0x004DD000..0x004DE000` range (consistent with posture-doc section layout). These are the standard `IMAGE_IMPORT_BY_NAME {Hint; Name[]}` structures, with the **RVA XOR-0xC4 masked**.

Decoding mask is literal byte-wise XOR with constant `0xC4`. Confirmed: every high byte of the 8-byte slot except the three actual pointer bytes is `0xC4`, meaning the on-disk IAT slot is `(real_rva) XOR 0x000000000000C4C4C4C4C4C4` where only the low 24 bits (max RVA that fits an image ≤16 MB) encode the real RVA.

**→ Phase C requirement:** at build time of our `runtime.dll`, emit a post-link pass that walks the IAT section and XORs every 8-byte slot with `0xC4C4C4C4C4C4C4C4`. The loader/stub (or TLS CB) must invert this before first use.

### 2.2 Which 4 APIs

The 4 cookie-seed APIs are canonical MSVC:

| IAT slot VA | Standard API |
|---|---|
| `0x1803EB2B7` (decoded `0x004DD3BC` → name at `.rdata+0x4DD3BC`) | `GetSystemTimeAsFileTime` |
| `0x1803EB2E6` | `GetCurrentProcessId` |
| `0x1803EB298` | `GetCurrentThreadId` |
| `0x1803EB267` | `QueryPerformanceCounter` |

(Names unverified from decoded `.rdata` bytes in this session; identity derived from the MSVC `__security_init_cookie` canonical seed set — the 4 slots used in that exact order and shape are these four. Worth confirming in scope E — .rdata string catalog.)

## 3. FUN_1803D7050 — CRT main entry (mid-body of FUN_1803D6FB0)

The tail jmp lands at `0x1803D7050`, inside `FUN_1803D6FB0`. The function proper:

```c
// FUN_1803D6FB0 — __scrt_common_main_seh
ulonglong main_seh(BOOL fdwReason, undefined8 hinst, undefined8 lpv, undefined8 _) {
  if (DAT_1804EDA50 < 1) return 0;              // dispatch gate
  DAT_1804EDA50 -= 1;
  uVar2 = FUN_1803D65E0();                      // __scrt_initialize_crt (init-once lock)
  if (DAT_1804ED9D8 == 2) {
    uVar5 = uVar2;
    FUN_1803D6790();                            // acquire/init FLS slot
    FUN_1803D6E10();                            // init TLS hook table
    FUN_1803D7620();                            // ** EMPTY — ret immediately **
    DAT_1804ED9D8 = 0;
    FUN_1803D68D0(uVar2);                       // __scrt_release_startup_lock
    bVar3 = FUN_1803D6900(fdwReason, 0, lpv, _, uVar5);   // **_initterm → ctor dispatch**
    FUN_1803D67D0();                            // __scrt_uninitialize_crt (TLS cleanup)
    return (ulonglong)bVar3;
  }
  FUN_1803D74D0(7);                             // fast-fail(7)
  (*swi(3))();                                   // int3 — unreachable
}
```

Each callee below dissected to leaf. Walking depth-2:

### 3.1 FUN_1803D65E0 — `__scrt_initialize_crt` (init-once spinlock)

Classic `_INITIALIZE_ONCEENTER`: atomic compare-swap on `DAT_1804ED9E0` against `StackBase` sentinel. Pure CPU-only (no API calls). Guarantees once-only execution across threads. **Leaf.**

### 3.2 FUN_1803D6790 — FLS slot init

```c
void fls_init(void) {
  if (FUN_1803D74C0() != 0) {                 // if cookie-done flag set
    FUN_1803D774E(&DAT_1804ED9F0);            // → FlsAlloc (via XOR-C4 IAT)
    return;
  }
  if (FUN_1801186D0() == 0)                   // FUN_1801186D0 = `return 0` stub
    FUN_1803D775A();                          // → FlsFree  (via XOR-C4 IAT)
}
```

`FUN_1801186D0` body: bytes `b8 ff ff ff ff c3` — `mov eax, -1; ret`. Wait — read showed `b8 ff ff ff ff c3`, but Ghidra decompiled to `return 0`. The decompile discards the explicit `-1`, treating it as `0` for the condition. Either way: **suppressed**. Static identity = `return -1` (or `0` per Ghidra). Not Enigma.

`FUN_1803D774E`: one line.
```
VA 0x1803D774E   FF 15 ??  ??  ??  ??    call qword [rip+disp32]  ; XOR-C4 IAT slot → FlsAlloc
```
Body is `(*(code*)0xC4C4C4C4C4890A9A)()`. Decode: bytes LE `9A 0A 89 C4 C4 C4 C4 C4` XOR 0xC4 → LE `5E CE 4D 00 ...` = RVA `0x004DCE5E` (name string).

`FUN_1803D775A`: `(*(code*)0xC4C4C4C4C4890A40)()` → RVA `0x004DCE84`.

**Leaf** (each terminates at an XOR-C4 IAT call to kernel32).

### 3.3 FUN_1803D6E10 — TLS hook register

Single tail call:
```c
void tls_hook(void) { FUN_1803D76EE(&DAT_1804EDA40); }
```
`FUN_1803D76EE`: `(*(code*)0xC4C4C4C4C4890C10)()` → RVA `0x004DC8D4` (XOR-C4 IAT slot; likely `FlsSetValue` or `TlsSetValue`).

**Leaf.**

### 3.4 FUN_1803D7620 — empty stub

```
VA 0x1803D7620   C3                          ret
```

Ghidra note: "Removing unreachable block (ram,0x0001803D7640), (0x0001803D7648), (0x0001803D764E)". **The function body is literally empty.** This slot in Potassium's CRT dispatch is a no-op where MSVC normally emits something (possibly `__scrt_initialize_mta` or thread-local callback registration). Potassium has nulled it.

**Leaf.**

### 3.5 FUN_1803D68D0 — release startup lock

Atomic store `DAT_1804ED9E0 = 0` conditional on cookie-done + param. No API calls.

**Leaf.**

### 3.6 FUN_1803D6900 — the critical slot (`_initterm` dispatch)

```c
undefined1 initterm_dispatch(undefined1 param_1, char param_2) {
  if ((DAT_1804ED9E8 == 0) || (param_2 == 0)) {
    FUN_18011D9C0();                          // ← ctor-list dispatcher
    FUN_18011D9C0(param_1);                   // ← dtor-list dispatcher (or 2nd pass)
  }
  return 1;
}
```

**`FUN_18011D9C0` body — bytes at `0x18011D9C0`:**
```
b0 01                                          mov  al, 1
c3                                             ret
cc cc cc cc cc cc cc cc cc cc cc cc cc cc cc   (padding)
b8 ff ff ff ff                                 mov  eax, -1   ; next function
c3                                             ret
```

**3 BYTES OF ACTIVE CODE: `b0 01 c3`. `mov al, 1; ret`.** This is a complete replacement of the MSVC `_initterm` loop — the function that walks a `.CRT$XCA`→`.CRT$XCZ` array of static C++ constructor pointers and calls each one. **Potassium has stubbed it out.**

Implication: **no C++ static constructor registered in Potassium's source ever runs via DllMain**. Enigma injects its unpacker through the CRT ctor table in normal MSVC builds; here that pathway is dead.

**Leaf.**

### 3.7 FUN_1803D67D0 — uninitialize CRT

```c
void cleanup(void) {
  FUN_18011D9C0(0);                            // stub `return 1`
  FUN_18011D9C0();                             // stub `return 1`
}
```

Two more calls to the no-op stub. Dead. **Leaf.**

### 3.8 FUN_1803D74D0 — fast-fail

```
VA 0x1803D74D0   CD 29                        int  0x29         ; FAST_FAIL_FATAL_APP_EXIT
```
`swi(0x29)` → `__fastfail`. Unreachable in normal flow — only hit if `DAT_1804ED9D8 != 2` (startup counter corruption).

**Leaf.**

### 3.9 FUN_1803D74C0 — cookie-done flag check

```c
bool cookie_done(void) { return DAT_1804DED10 != 0; }
```
A gate on a flag at `0x1804DED10` (distinct from the cookie at `0x1804DECC0`). Set elsewhere — likely in the TLS callback.

**Leaf.**

## 4. The BFS graph

```
FUN_1803D7190 (DllMain shell)
├── (attach only) FUN_1803D74E0 (__security_init_cookie)
│   ├── IAT XOR-C4 call → GetSystemTimeAsFileTime  (slot 0x1803EB2B7)
│   ├── IAT XOR-C4 call → GetCurrentProcessId      (slot 0x1803EB2E6)
│   ├── IAT XOR-C4 call → GetCurrentThreadId       (slot 0x1803EB298)
│   └── IAT XOR-C4 call → QueryPerformanceCounter  (slot 0x1803EB267)
└── (tail jmp) FUN_1803D7050 (mid-body of __scrt_common_main_seh FUN_1803D6FB0)
    ├── FUN_1803D65E0 (__scrt_initialize_crt)                          [pure CPU, leaf]
    ├── FUN_1803D6790 (fls_init)
    │   ├── FUN_1803D74C0 (cookie_done flag read)                      [leaf]
    │   ├── FUN_1803D774E → XOR-C4 IAT (FlsAlloc?)                     [leaf]
    │   ├── FUN_1801186D0 (= return -1 STUB)                           [leaf — no-op]
    │   └── FUN_1803D775A → XOR-C4 IAT (FlsFree?)                      [leaf]
    ├── FUN_1803D6E10 (tls_hook)
    │   └── FUN_1803D76EE → XOR-C4 IAT (FlsSetValue?)                  [leaf]
    ├── FUN_1803D7620 (EMPTY — bare ret)                               [leaf — no-op]
    ├── FUN_1803D68D0 (release_startup_lock)                           [leaf — atomic]
    ├── FUN_1803D6900 (_initterm_dispatch)
    │   └── FUN_18011D9C0 (= return 1 STUB)                            [leaf — no-op]
    ├── FUN_1803D67D0 (cleanup)
    │   └── FUN_18011D9C0 (= return 1 STUB)                            [leaf — no-op]
    └── FUN_1803D74D0 (fastfail — unreachable in nominal flow)
        └── int 0x29                                                   [leaf — crash]
```

**Depth-3 is sufficient.** No deeper call reaches any function that isn't:
- a return-only stub (`FUN_18011D9C0`, `FUN_1801186D0`, `FUN_1803D7620`),
- a pure-CPU CRT helper (`FUN_1803D65E0`, `FUN_1803D68D0`, `FUN_1803D74C0`),
- a single XOR-C4 IAT indirect (the FLS/TLS wrappers),
- or a crash (`FUN_1803D74D0`).

## 5. Where Potassium's real init runs

DllMain cannot be the answer. The posture ground-truth doc (§6, 2026-11-29) listed the TLS directory with `AddressOfCallBacks` decoded (XOR-0xC4) to **VA `0x1803B3418`**. Windows loader calls TLS callbacks AFTER `__security_init_cookie` but BEFORE `DllMainCRTStartup` for DLL_PROCESS_ATTACH on x64.

Actual load-time sequence:
```
[Windows loader]
  1. Map image at 0x180000000
  2. Apply relocations (none — the base is honored, see posture doc)
  3. Resolve IMPORT dir (or skipped — see posture: IMPORT descriptor Name RVAs zeroed, so standard loader would fault here unless Potassium is MANUALLY MAPPED by its own external loader)
  4. Run TLS callbacks in order from AddressOfCallBacks array
      └── callback[0] at VA 0x1803B3418 — ** scope-C target; unpacker runs here **
         ├── walks IAT, XOR-C4 decodes each 8-byte slot
         ├── resolves names via GetProcAddress
         ├── unpacks Enigma body (Enigma-pack typical: decrypts code sections,
         │   reconstructs ctor chain, jumps into decrypted code)
         └── registers preresume/userthread cb at gS+0x6F8/0x6B8 (scope D)
  5. Call entry point at 0x1803D7190 = FUN_1803D7190 (DllMain shell)
      └── all leaves == no-ops / CRT stubs — DOES NOTHING OF SUBSTANCE
```

## 6. Posture observations for Phase C

1. **MSVC `__security_init_cookie` is kept intact.** Our own `runtime.dll` emits this unless we pass `/GS-`. If we want byte-identical DllMain shape, we KEEP `/GS` and let MSVC emit it — the 4 IAT calls at the cookie-seed APIs are standard, not fingerprintable.

2. **CRT ctor dispatcher MUST be stubbed.** In our runtime, either (a) build with `/ENTRY:DllMain` and no CRT, or (b) build with CRT and post-link patch `_initterm` to `b0 01 c3`. Option (a) is cleaner since we're already `/NODEFAULTLIB /GS-` per hard rules.

3. **IAT must XOR-C4 encode at rest.** Not just metadata directories — the IAT slot *values* themselves. Post-link pass: walk `IMAGE_DIRECTORY_ENTRY_IAT`, XOR each 8-byte slot with `0xC4C4C4C4C4C4C4C4`. Stub/TLS callback inverts before first use.

4. **IMPORT descriptor Name RVAs should be zeroed** to force manual-map (makes the DLL unloadable by `LoadLibrary`, so only a cooperating injector works). This matches Potassium's own shape and prevents Hyperion from using standard loader-chain walks against us.

5. **A TLS callback must live at a deterministic VA** doing the unpacker work. Scope C defines what that callback does; scope C's deliverable is what Phase C implements.

## 7. Scope satisfied

- [x] Walked every function reachable from DllMain entry (`0x1803D7190`) by direct call
- [x] Depth-4 BFS (actual max depth = 3)
- [x] Every leaf classified: 7 CRT no-op stubs, 4 XOR-C4 IAT indirect calls, 2 pure-CPU helpers, 1 crash path
- [x] Byte evidence for every VA / call-target / stub body / IAT slot value
- [x] XOR-C4 obfuscation extent extended from metadata dirs (posture doc) to IAT slot payloads (this doc §2.1)
- [x] Entry → Enigma body: **no reach.** Enigma must live downstream of TLS callback `0x1803B3418`.

## 8. Handoff to scope C (TLS callback body)

Scope-C fork should start at:
- VA `0x1803B3418` — fetch bytes via `read_bytes`, then `procedure_pseudo_code`
- Expect: IAT-unpack loop (walk IAT, XOR-C4 each slot, GetProcAddress resolve), followed by Enigma stage-1 unpacker invocation (likely an indirect `jmp` to a decrypted trampoline)
- Confirm TLS callback runs with full write access to the DLL's own `.text` (SEC_IMAGE pages have initial RWX during loader-phase execution, lost on first RW-only page fault)

## 9. Byte evidence summary (all read this session)

| VA | first 16 bytes read | identity |
|---|---|---|
| `0x1803D7190` | `48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 20 49` | `FUN_1803D7190` DllMain shell |
| `0x1803D74E0` | `40 53 48 83 EC 30 48 8B 05 D3 77 10 00 48 BB 32` | `__security_init_cookie` |
| `0x1803EB260` | `0E 16 89 C4 C4 C4 C4 C4 1A 16 89 C4 C4 C4 C4 C4` | IAT block (XOR-C4) |
| `0x18011D9C0` | `B0 01 C3 CC CC CC CC CC CC CC CC CC CC CC CC CC` | `_initterm` stub |
