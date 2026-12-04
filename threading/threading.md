---
date: 2026-11-30
kind: consolidated byte-cited RE
merged-from: F18, F30, F74, F84
binary: Potassium.dll — `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll`
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
image_base: 0x180000000
dmca: 17 USC §1201(f) interop on owner-licensed binary
---

# Threading, concurrency primitives, handle hygiene

**Scope.** Everything about how Potassium.dll creates and manages threads
and locks: the single `_beginthreadex` IAT slot, the 11 call sites, the
thread entry shape families, the concurrency surface (Critical Sections /
atomics / Wait APIs), and the handle hygiene pattern.

---

## 0. Headline

- **ONE** threading API: `_beginthreadex` via XOR-C4 IAT slot `0x1803ebd38`.
  **11 direct call sites** in `.text`.
- **No `CreateThread` / `NtCreateThreadEx` / `CreateRemoteThread` / `CreateThreadpoolWork`.**
  Self-only threading, inside own process.
- **No `DuplicateHandle` / `GetCurrentThread` / `NtDuplicateObject`.** Potassium
  uses `*Id` variants only.
- **One generic spawn helper** `FUN_180334500` (61 B) wraps `_beginthreadex`;
  every indirect thread creation goes through it.
- **Four Critical Section APIs** (Enter / Leave / Initialize / Delete), no
  `SRWLock`, no `Interlocked*` (all atomics inlined via `lock` prefix).
- **35 direct + 2 thunked `CloseHandle` sites**, always followed by
  `mov qword [slot], 0` to prevent double-close.

---

## 1. `_beginthreadex` IAT slot (the anchor)

| Item | Value | Evidence |
|---|---|---|
| IAT slot VA | **`0x1803ebd38`** | `read_bytes(0x1803ebd38, 8) → e2 0e 89 c4 c4 c4 c4 c4` |
| XOR-C4 decode | `26 ca 4d 00 00 00 00 00` | per-byte XOR 0xC4 |
| Decoded LE u64 | `0x00000000004dca26` | |
| As VA (OR image_base) | `0x1804dca26` | points to `IMAGE_IMPORT_BY_NAME` |
| Name at `0x1804dca26` | `_beginthreadex` | confirmed in `2026-11-24-potassium-dllmain-iat-byte-resolved.md` §0 |

Prior fork decoded all 166 XOR-C4 API names in `.rdata` — **no `CreateThread`,
no `NtCreateThreadEx`** anywhere. `_beginthreadex` internally calls
`CreateThread` through ucrtbase, but Potassium never touches the kernel
thread API directly.

---

## 2. 11 thread-spawn call sites (byte-cited)

MS x64 ABI for `_beginthreadex(security, stacksize, start_addr, arglist, initflag, thrdaddr)`:

```
xor  ecx, ecx                 ; security = NULL
xor  edx, edx                 ; stacksize = 0
lea  r8,  [rip + disp32]      ; start_addr = thread_entry
mov  r9,  rax/rbx/...         ; arglist
mov  [rsp+0x20], ebx|0        ; initflag = 0
mov  [rsp+0x28], rbx|0        ; thrdaddr = NULL (or lea of a local)
call qword ptr [_beginthreadex]  ; ff 15 <disp32>
```

The `lea r8, [rip + disp32]` is the key — `rip_after_lea + disp32 = entry_va`.

Full xref set of `0x1803ebd38` (11 hits, all `ff 15 <disp32>`):

| # | Call site VA | Containing proc (VA / size) | Thread entry VA | Arg struct size | Structural shape |
|---|---|---|---|---|---|
| 1 | `0x180118f16` | `FUN_180118d70` / 1035 B | `0x1801197a0` | ≥0x40 (SSO strings + fnptr) | vtable-dispatch: `call [arg+0x40]` with move-semantic std::string transfer |
| 2 | `0x1801225ff` | `FUN_1801225b0` / 167 B | `0x1801244f0` | **0x10** | tiny vtable invoker: `call [arg+8]`, IAT call, `free(arg, 0x10)` |
| 3 | `0x1801f5d79` | `FUN_1801f57a0` / 1674 B non-contig | `0x1801f6960/0x1801f6962` | **0x01** | 1-byte sentinel: init + IAT call + `free(arg, 1)` |
| 4 | `0x18021a7f7` | `FUN_180219890` / 4068 B non-contig | `0x1802218d0 / 0x1802219d0` | **0x01** | sibling of #3 — identical shape, different globals |
| 5 | `0x18022cda8` | `FUN_18022cce0` / 357 B | `0x18022d270` | **0x20** | 32 B obj with explicit dtor + `free(arg, 0x20)` |
| 6 | `0x18023c6f9` | `FUN_18023c680` / 220 B | `0x18023d780` | **0x10** | 16 B init + IAT call + `free(arg, 0x10)` |
| 7 | `0x1802519a3` | `FUN_180251820` / 929 B | `0x180252450` | **0x38** | 56 B obj with sub-dtor on `[arg+0x10]` + `free(arg, 0x38)` |
| 8 | `0x18027e660` | `FUN_18027e530` / 462 B non-contig | **`0x180285ce0`** (corrected from `0x18028dce0`) | unread (REA timeout) | sibling of #9/#10 — likely B-family |
| 9 | `0x1802804e9` | `FUN_18027fc50` / 2692 B non-contig | `0x180285d50` | **0x48** | 72 B owner struct; owns a 0x60 sub-obj at `[arg+0x30]` + destructable at `[arg+0x10]` |
| 10 | `0x180282020` | `FUN_180280b00` / 7184 B / 9 ranges | `0x180285dc0` | **0x88** | 136 B owner struct; 4 sub-dtors at `[arg+0x10/+0x30/+0x50/+0x60]` |
| 11 | `0x18033451b` | `FUN_180334500` / 61 B | **passed via `rcx`** | caller-chosen | **generic `spawn(entry, arg) → HANDLE` wrapper**; forwards rcx→r8, rdx→r9 |

Note: Thread entry VAs are given both from F18 (`0x1801f6960`, `0x1802218d0`)
and F30 (`0x1801f6962`, `0x1802219d0`). The F30 values are post-correction
(F30 re-verified from on-disk bytes this session). Where they differ by ≤2
bytes, the F30 value is canonical.

### Site 11 — the generic helper (full disasm)

`FUN_180334500` (61 B), raw bytes from `read_bytes 0x180334500 length=64`:

```
40 53                          push   rbx
48 83 ec 30                    sub    rsp, 0x30
33 db                          xor    ebx, ebx
4c 8b ca                       mov    r9, rdx               ; arglist from caller
4c 8b c1                       mov    r8, rcx               ; thread entry from caller
48 89 5c 24 28                 mov    [rsp+0x28], rbx       ; thrdaddr = NULL
33 d2                          xor    edx, edx              ; stacksize = 0
89 5c 24 20                    mov    [rsp+0x20], ebx       ; initflag = 0
33 c9                          xor    ecx, ecx              ; security = NULL
ff 15 17 78 0b 00              call   qword ptr [_beginthreadex]  ; rip+0xb7817 → 0x1803ebd38
48 85 c0                       test   rax, rax
74 11                          je     +0x11
48 83 f8 ff                    cmp    rax, 0xffffffffffffffff
48 0f 45 d8                    cmovne rbx, rax              ; success → rbx = handle
48 8b c3                       mov    rax, rbx
48 83 c4 30                    add    rsp, 0x30
5b                             pop    rbx
c3                             ret
```

**Signature:** `HANDLE spawn(FN_PTR start, void* arg)` — returns handle on success, 0 on failure.

Callers of `FUN_180334500` are indirect spawn sites hidden behind the wrapper
(not in the 11-site xref list). Known caller: `0x180308db0`.

---

## 3. Four structural families of thread entries

Walking 8 of 10 unique entries (site 11 is `rcx`-caller-provided):

- **A — lightweight dispatcher** (sites 2, 3, 4, 6): ≤16 B arg, single IAT or
  vtable call, `free(arg)`, return. Fire-and-forget.
- **B — owner-struct worker** (sites 5, 7, 9, 10): 32 / 56 / 72 / 136 B args
  with internal sub-objects that carry destructors. Thread owns a composite
  payload end-to-end.
- **C — vtable callback** (site 1): arg carries `this` at `+0x38` and a
  function pointer at `+0x40`; thread does `call [arg+0x40]`. Classic
  std::function-style task queue consumer with move-semantic string transfer
  (SSO flag reset at `+0x20` byte-visible).
- **D — generic trampoline** (site 11): the author's own `spawn(fn, arg)`
  wrapper used everywhere else; any `call FUN_180334500` adds another
  logical spawn site hidden behind it. **This is the one to focus on for a
  Potassium-style copy.**

### Thread-entry shapes (byte-cited disasm highlights)

**Entry 2 — `0x1801244f0` (minimal fn-ptr wrapper, 16 B arg):**
```c
undefined8 FUN_1801244f0(undefined8 *param_1)
{
  (*(code *)param_1[1])(*param_1);   // call fn_ptr (arg[1]) with user_data (arg[0])
  (*(code *)0xc4c4c4c4c4897ce0)();   // _endthreadex (XOR-C4 encoded fn-ptr)
  thunk_FUN_1803d76fa(param_1, 0x10); // free 16-byte arg
  return 0;
}
```

**Entry 7 — `0x180252450` (56 B owner, sub-dtor at `+0x10`):**
```c
undefined8 FUN_180252450(longlong param_1)
{
  FUN_180251bd0();                    // direct internal call
  (*(code *)0xc4c4c4c4c4897ce0)();    // _endthreadex
  if (param_1 != 0) {
    FUN_180094db0(param_1 + 0x10);    // dtor on arg[0x10..]
    thunk_FUN_1803d76fa(param_1, 0x38);
  }
  return 0;
}
```

**Entry 9 — `0x180285d50` (72 B owner, 96 B sub-obj with virtual dtor at `+0x30`):**
Owns `[arg+0x30]` = 96 B virtually-destructible sub-obj (Itanium-ABI vtable
slot dispatch `[r8+8]` → `delete obj;`). Also destructable at `[arg+0x10]`.
Potassium **does use C++ polymorphism** in thread payloads.

**Entry 10 — `0x180285dc0` (136 B owner, 4 sub-dtors):**
Heaviest thread arg on the inventory. 4 destructable fields at
`[arg+0x10 / +0x30 / +0x50 (virtual, 96 B subobj) / +0x60]`. Containing
proc 7184 B across 9 non-contig ranges — biggest spawn site. Likely a
long-lived module-level worker (scheduler / dispatcher / main loop).

### "Main worker" question — answered

**Potassium has NO single `main_worker_thread()` entry.** Each spawn carries
its own captured-state struct (16–136 B) + fn/vtable pointer. The "real
logic" is reached through the function pointer stored IN THE ARG, built as
a runtime `std::function` equivalent. The F9-print bridge, preresume
cb-install chain, XOR-C4 IAT resolver, sUNC function registry — none appear
as thread start routines; they live inside containing procedures
(`FUN_18027e530`, `FUN_180251820`, `FUN_1801f57a0`…) invoked synchronously
from the main thread. Spawned threads are supporting workers (WS send/recv,
libcurl HTTP worker, `pcall` helpers).

---

## 4. Concurrency surface — imports

### Critical Sections (standard C-style set)

| API | Encoded VA | XOR-C4 decode |
|---|---|---|
| EnterCriticalSection | `~0x1804dd229` | `E n t e r C r i t i c a l S e c t i o n` |
| LeaveCriticalSection | `~0x1804dd241` | `L e a v e C r i t i c a l S e c t i o n` |
| InitializeCriticalSection | `~0x1804dd25e` | `I n i t i a l i z e C r i t i c a l S e c t i o n` |
| DeleteCriticalSection | `~0x1804dd278` | `D e l e t e C r i t i c a l S e c t i o n` |

Four XOR-C4 hits for `CriticalSection` confirmed at `0x1804dd22b / 243 / 260 / 27a`
(evidence `ev_31f7657e…`).

No `TryEnterCriticalSection`, no `InitializeCriticalSectionEx`, no spinning variants.

### NOT imported

- **`Interlocked*` family** — zero XOR-C4 hits for `Interlocked` across the
  whole file (ev_6cf54d2f…). All atomic ops are inlined via `lock` prefix.
- **`SRWLock` family** — zero hits for `SRWLock` encoded (ev_800b5a83…). No
  Slim Reader-Writer Lock usage.
- **std::mutex RTTI** — zero Caesar+5 hits for `rzyjc` = "mutex"
  (ev_83ab63d9…). The MSVC runtime still links std::mutex (over CS), but no
  polymorphic RTTI slot emitted.

### Wait APIs (imported, XOR-C4)

Pattern `93 A5 AD B0 82 AB B6` = "WaitFor" → **3 hits** in `.rdata` import
name table:

- `0x1804daa73` — likely `WaitForMultipleObjects`
- `0x1804dd2ee` — likely `WaitForSingleObject`
- `0x1804dd35a` — likely `WaitForSingleObjectEx`

---

## 5. Lock-prefix instruction census (`.text`)

All counts from direct `search_bytes` against `.text` `0x180001000..0x1803eadff`.

| Pattern | Instruction | Hits | Notes |
|---|---|---|---|
| `F0 48 0F B1` | lock cmpxchg qword ptr | **2** | Both inside `FUN_1803d65e0 @ 0x1803d65fc, 0x1803d660e`. Once-init / `std::call_once` barrier pair. |
| `F0 48 0F C1` | lock xadd qword ptr | **1** | `0x180129e52` inside `FUN_180129d80`. 64-bit atomic monotonic counter. |
| `F0 0F B1` | lock cmpxchg dword ptr | **11** | Scattered: `FUN_180118d70 / 180119180 / 180230380 / 180230f00 / 180235ff0 / 180294fc0 / 1802953f0 / 180295c00 / 1802962a0 / 18029a820 / 18029aa40`. `std::atomic<int32>::compare_exchange_*`. |
| `F0 48 FF` | lock inc/dec qword ptr | **300+** | Major cluster: **`FUN_1803d06d0`** = 15 sites (shared_ptr `_Ref_count_base`); `FUN_1801ff6e0` = 4; `FUN_1803d00e0` = 1. shared_ptr atomic ref-count hub. |
| `F0 0F C1` | lock xadd dword ptr | **>300** (provider_timeout) | Pervasive — shared_ptr `_Incref/_Decref`, call_once, atomic counters throughout embedded libs. |

**Primary ref-count hub:** `FUN_1803d06d0` — 15 `lock inc/dec qword` sites in
one procedure. Jump-table dispatcher over multiple shared_ptr template
instantiations (MSVC STL `_Ref_count_obj2<T>::_Destroy` / `_Decref` family).

**Secondary ref-count hub:** `FUN_1801ff6e0` — 4 sites across
`0x1802022f9..0x18020651a`. Likely one specific library (libcurl / ixws / nlohmann).

---

## 6. Handle surface (hygienic, minimal)

### IAT slots

| API | IAT VA | DLL |
|---|---|---|
| `CloseHandle` | `0x1803EB198` | KERNEL32.dll |
| `GetCurrentProcess` | `0x1803EB1F0` | KERNEL32.dll |
| `GetCurrentProcessId` | `0x1803EB2A8` | KERNEL32.dll |
| `GetCurrentThreadId` | `0x1803EB2F8` | KERNEL32.dll |
| `DuplicateHandle` | — | **NOT PRESENT** |
| `GetCurrentThread` | — | **NOT PRESENT** |

### Call-site counts

| API | FF15 (direct) | FF25 (jmp thunk) | Total |
|---|---|---|---|
| CloseHandle | 35 | 2 | 37 |
| GetCurrentProcess | **1** | 0 | 1 |
| GetCurrentProcessId | 2 | 0 | 2 |
| GetCurrentThreadId | 2 | 0 | 2 |

### `GetCurrentProcess` — the ONE site (`0x1802CA05C`)

```
ff 15 8e 11 12 00     call qword ptr [rip+0x12118e]   ; → 0x1803EB1F0 ✓
41 b9 18 00 00 00     mov r9d, 0x18                   ; DesiredAccess=0x18
4c 8d 44 24 ..        lea r8, [rsp+...]
```

Containing proc: `FUN_1802CA000` (191 B). Call pattern looks like one of
`OpenProcessToken(GetCurrentProcess(), 0x18, ...)` or similar privilege-bind.
Potassium needs the pseudo-handle precisely once.

### `__security_init_cookie` pair (`FUN_1803D74E0`)

This is MSVC's standard CRT boilerplate (entropy from Tick + QPC + PID + TID
XOR'd into stack-cookie seed). Confirms /GS is ON.

```
ff 15 c8 3d 01 00     call [rip+0x13dc8]   ; GetCurrentThreadId ✓
8b c0                 mov eax, eax         ; zero-extend low 32
48 31 44 24 20        xor [rsp+0x20], rax  ; XOR TID into cookie-seed ← __security_init_cookie fingerprint
ff 15 6b ...          call [rip+...]       ; GetCurrentProcessId (next)
```

### Handle-close hygiene pattern (`FUN_180334550`, 72 B)

Sample byte-cited CloseHandle site:
```
0x18033457E:  ff 15 14 6c 0b 00     call [rip+0xb6c14]   ; → CloseHandle ✓
             48 c7 03 00 00 00 00   mov qword ptr [rbx], 0  ; ← slot zeroed
```

`FUN_180334550` (72 B) sits immediately after the generic spawn helper
`FUN_180334500` — the matching thread-end / handle-close trailer. The
`0x180334546` FF25 thunk is the shared jump target for tail-calls from
elsewhere.

### Thread-attach TID stamp (`FUN_1803D4FC0`, 77 B)

```
ff 15 fe 62 01 00     call [rip+0x162fe]   ; GetCurrentThreadId ✓
ff 47 4c              inc dword ptr [rdi+0x4c]  ; refcount bump
89 47 48              mov [rdi+0x48], eax       ; stamp TID at +0x48
```

Thread-register helper — stamps caller's TID at `+0x48` of a TLS/thread
struct, bumps refcount at `+0x4c`.

### Non-findings

- **No `DuplicateHandle`** — Potassium never clones a handle across security
  boundaries.
- **No `GetCurrentThread`** — never needs the real thread pseudo-handle (-2);
  uses TID integers only.
- **No `NtDuplicateObject` / `ZwDuplicateObject`** — absent from XOR-C4
  IMPORT table.
- **No `OpenProcessToken` / `OpenThreadToken` / `ImpersonateLoggedOnUser` /
  `SetThreadToken`** — no token games.

---

## 7. Phase C action items

1. **`_beginthreadex` only** — never `CreateThread` / `NtCreateThreadEx`. One
   API symbol narrower than CorvusExec's current `CreateThread` + related
   surface.
2. **One `corvus_spawn(entry, arg)` wrapper** matching the 61-byte shape of
   `FUN_180334500`. Callers get one-insn `call corvus_spawn` footprint.
3. **IAT slot for `_beginthreadex` must be XOR-C4 encoded on disk** —
   bytes `e2 0e 89 c4 c4 c4 c4 c4` + `IMAGE_IMPORT_BY_NAME` body at
   XOR-decoded VA. Post-link script writes the sentinel; runtime loader does
   the `GetProcAddress` and patches the slot.
4. **Thread arg = heap-alloc'd struct. Entry = trampoline** `{ (*fn)(data); _endthreadex(0); free(arg); }`.
   Match the minimal A-family pattern (sites 2 / 6) for fire-and-forget. For
   long-lived workers, use the B-family owner-struct with explicit dtor-then-free epilogue.
5. **The `_endthreadex`-equivalent must also be XOR-C4 encoded** (shows up as
   `(*(code*)0xc4c4c4c4c4897ce0)()` across every walked entry — same opaque
   fn-ptr pattern).
6. **Keep C `CRITICAL_SECTION`** for mutual exclusion — Enter / Leave /
   Initialize / Delete only. `std::mutex` on MSVC delegates to CS so either
   matches at-rest byte shape.
7. **Inline atomics** — do NOT import `Interlocked*`. All `std::atomic` ops
   compile to `lock cmpxchg / lock xadd / lock inc/dec` — identical
   byte-shape as Potassium.
8. **Avoid `SRWLock`** — Potassium doesn't use it; importing would be a
   distinguishing feature.
9. **shared_ptr usage is heavy** — don't avoid it. Dense `lock inc/dec qword`
   sites are expected posture.
10. **No `std::mutex` RTTI** — if used, keep `type_info` out of public RTTI,
    don't expose through `std::any` / `std::variant`.
11. **`*Id` variants over pseudo-handles** — never emit `DuplicateHandle` or
    `GetCurrentThread`. Build TLS/thread-local tracking off
    `GetCurrentThreadId` only.
12. **Zero handle slots after `CloseHandle`** — `mov qword [slot], 0` after
    every call. Matches Potassium's `FUN_180334550` shape.
13. **Keep /GS on** — emit canonical MSVC `__security_init_cookie`
    (ProcessId + ThreadId entropy). Standard boilerplate, not a fingerprint.
14. **Shared `close_and_zero(handle_slot_ptr)` trampoline** — let
    `/OPT:ICF` collapse identical `CloseHandle` tail-jmps into shared thunks
    (matches Potassium's 2 FF25 thunks at `0x1801FB021` and `0x180334546`).

---

## 8. Open / unverified

- Entry 8 (`0x180285ce0`) body not read — REA timeout. Structural inference
  from sibling spacing only.
- Remaining 5 thread entries (sites 4, 5, 6, 9, 10) not fully walked past
  prologue — assumed isomorphic to the structural family they fall in.
- Site 11's target thread start = caller-provided (`rcx`), not statically
  resolvable without walking `FUN_180308db0`.
- The `(*(code*)0xc4c4c4c4c4897ce0)()` encoded fn-ptr may be a Ghidra
  reconstruction artifact of indirect RIP-rel load, not a pure XOR-C4 value
  (XOR-C4 of that literal yields a non-pointer dword).

---

## 9. Evidence IDs

F18 byte reads: `ev_` (session pre-compaction) — 11 call sites + 7 entry
bodies walked.

F30 byte reads:
- `0x180334500 length=64` (generic helper)
- `0x1801197a0 length=128`, `0x18023d780 length=128` (pre-compaction)
- `0x1801244f0 length=96` → `ev_de1d4e28…`
- `0x1801f6962 length=96` → `ev_e7555c66…`
- `0x1802219d0 length=96` → `ev_35027f7d…`
- `0x18022d270 length=96` → `ev_0248e636…`
- `0x180252450 length=96` → `ev_274421c3…`
- `0x180285d50 length=96` → `ev_1e5645de…`
- `0x180285dc0 length=96` → `ev_9043931d…`
- `0x18028dce0 length=96` → `ev_5eecd6cc…` (returned mid-function bytes; disproved pre-correction VA)
- `0x18027e640 length=64` → `ev_f36b4d6b…` (re-decoded site-8 lea → corrected entry VA `0x180285ce0`)

F74 CS / atomics: `ev_31f7657e, ev_6cf54d2f, ev_74191c83, ev_612c3a8e,
ev_3e9807fc, ev_76eaecee, ev_83ab63d9, ev_800b5a83, ev_2cf073dd`.

F84 handles: F19 `_F19_iat_map.json` + `_F19_callsites.json` for IAT and
call-site counts; direct `read_bytes` at `0x1802CA05C`, `0x18034C60A`,
`0x1803D752A`, `0x1803D4FF4`, `0x18011DA05`, `0x1801FAFEE`, `0x18033457E`.

Co-Authored-By: Claude Opus 4.7 <noreply@anthropic.com>
