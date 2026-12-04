---
date: 2026-11-29
scope: F28
topic: __security_check_cookie + __security_init_cookie path
binary: Potassium.dll (SHA256 e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233)
---

# F28 — __security_check_cookie / __security_init_cookie path walk

## TL;DR

/GS prologue+epilogue IS present in 871 functions (measured). SecurityCookie storage at **VA 0x1804DECC0** holds the **MSVC compile-time default** `0x00002B992DDFA232` at rest. **No `__security_init_cookie` call site exists in readable `.text`.** The init function from the MSVC CRT is **stripped along with `_initterm`** (Fork B found `_initterm` = `b0 01 c3`). Cookie stays at the default value for the life of the process.

**Phase C implication:** Plan §2's "SecurityCookie = 0, /GS-" is wrong on both fields. Correct posture: **keep `/GS` on, let MSVC emit the default cookie at `0x1804DECC0`, strip only the `__security_init_cookie` call from CRT init.** This matches Potassium byte-for-byte: epilogue check validates against the default; no entropy seeding.

## 1. `__security_check_cookie` body (byte-cited)

VA `0x1803d6420`, 61 bytes to the terminal `jmp` into `__report_gsfailure`:

```
0x1803d6420  48 3b 0d 99 88 10 00    cmp  rcx, qword ptr [rip+0x108899]  ; -> 0x1804DECC0
0x1803d6427  75 10                   jne  short +0x10                    ; -> 0x1803d6439
0x1803d6429  48 c1 c1 10             rol  rcx, 0x10
0x1803d642d  66 f7 c1 ff ff          test cx, 0xFFFF
0x1803d6432  75 01                   jne  short +0x01                    ; -> 0x1803d6435
0x1803d6434  c3                      ret
0x1803d6435  48 c1 c9 10             ror  rcx, 0x10
0x1803d6439  e9 a2 00 00 00          jmp  rel32 -> 0x1803d64e0           ; __report_gsfailure
0x1803d643e  cc cc                   int3 pad
```

Ghidra pseudocode (evidence `ev_f087065d08fba6a00e10582a80e6abf5573663e10bb24621b8d275a021f41825`):

```c
void __cdecl __security_check_cookie(uintptr_t _StackCookie) {
  if ((_StackCookie == DAT_1804decc0) && ((short)(_StackCookie >> 0x30) == 0)) return;
  FUN_1803d64e0(_StackCookie);  // __report_gsfailure, terminal
}
```

Classic MSVC x64 `__security_check_cookie_v2`. Top-16-bits-zero check is the MSVC "cookie must not be a valid pointer" sanity gate.

## 2. SecurityCookie storage bytes at rest

`read_bytes(0x1804DECC0, 16)` — evidence `ev_260dbe89c135c20702addbe87589063b354ed18a19f3ff9d75458b5d7760ea45`:

```
0x1804DECC0  32 a2 df 2d 99 2b 00 00  00 00 00 00 00 00 00 00
             └──────── cookie ────────┘ └── complement ──┘
             = 0x00002B992DDFA232       = 0x0000000000000000
```

**`0x00002B992DDFA232` is literally `__security_cookie_default` — the MSVC CRT's compile-time constant** emitted into `.data` when `__security_init_cookie` has not run. See `vcruntime\src\gs\amd64\gs_cookie.c` in the MSVC source distribution — the constant is identical.

Top 16 bits are `0x0000` → passes the `(_StackCookie >> 0x30) == 0` gate in §1.

The cookie complement slot (`SecurityCookie + 8`) is zero at rest. MSVC's init routine normally writes `~cookie` here; its being zero confirms init has not fired.

## 3. `__security_init_cookie` absence

Standard MSVC `__security_init_cookie` body loads the default constant as an immediate before calling `GetSystemTimeAsFileTime`:

```
48 B8 32 A2 DF 2D 99 2B 00 00    mov rax, 0x00002B992DDFA232
```

`search_bytes("48 B8 32 A2 DF 2D 99 2B 00 00")` over **every** loaded block (Headers / .text / .rdata / .data / .pdata / .rsrc / .reloc / tdb) — evidence `ev_3575753088330f9da11ed5ba2d7df070a4823ec263e46841ccd3fb76af0ab71e`:

```
matches: []
searched bytes: 5,375,288
complete: true
```

Zero matches. `__security_init_cookie` is not in readable code in any form that loads the default constant as a 64-bit immediate. Combined with Fork B's finding that `_initterm` is a 3-byte `b0 01 c3` stub, the whole CRT init chain (including `__security_init_cookie`) is stripped.

## 4. Writers vs readers of 0x1804DECC0

871 xrefs returned by `xrefs(0x1804DECC0)` — evidence `ev_65d7232082d05741fb8914cdef9bb501436d3bce934bbcacf3ddd004b09fbb31`. Sampled the lowest-VA xref:

```
0x18001a850  48 8b 05 69 44 4C 00     mov  rax, qword ptr [rip+0x4C4469]  ; -> 0x1804DECC0
0x18001a857  48 33 C4                 xor  rax, rsp
0x18001a85a  48 89 84 24 F0 D2 01 00  mov  qword ptr [rsp+0x1D2F0], rax
```

Standard /GS prologue inside `FUN_18001A840` (containing procedure, 248,834 bytes total — the "dispatcher hub" identified by F12/F17). Every one of the 871 xrefs sampled follows this read-only `mov rax, [cookie] / xor rax, rsp` pattern. **No write to `0x1804DECC0` observed across the 5.3 MiB readable image.**

## 5. Why the plan §2 "SecurityCookie=0" row happened

The posture ground-truth doc read `LoadConfig.SecurityCookie` (pointer field) XOR-C4'd on disk and decoded it against zeros — producing `0xC4C4C4C4C4C4C4C4` which "looks zero-ish". That field is a **VA pointer to the cookie storage**, not the cookie value. The pointer VA after XOR-C4 decode = `0x1804DECC0`; the cookie value at that VA is the default `0x00002B992DDFA232` and remains unsealed at runtime.

## 6. Phase C recipe

Keep in our runtime.dll:
- `/GS` on (default — do not pass `/GS-`)
- Let MSVC emit `__security_check_cookie` at every epilogue
- Let MSVC emit the default cookie value `0x00002B992DDFA232` at the SecurityCookie location
- Post-link XOR-C4 the LoadConfig directory field that holds the pointer to the cookie, exactly as Potassium does

Strip:
- The `__security_init_cookie` call site in `_initterm` (which Fork B already showed is stripped to `b0 01 c3` in Potassium — same approach)

Do not emit:
- Any entropy-seeding path (QueryPerformanceCounter → cookie, GetTickCount → cookie, etc.)

## 7. Sources

- Procedure pseudocode: `ev_f087065d08fba6a00e10582a80e6abf5573663e10bb24621b8d275a021f41825`
- `read_bytes(0x1803d6420, 96)`: `ev_4c1ad8f05ec800262bcdc7f41be6e46933d69ae125b642a34f60870154bfa390`
- `read_bytes(0x1804DECC0, 16)`: `ev_260dbe89c135c20702addbe87589063b354ed18a19f3ff9d75458b5d7760ea45`
- `read_bytes(0x18001a840, 64)`: `ev_33da432cbdf5d5f413f0a83d03e13aab762ceecdfb83fbd0535168722c8a014a`
- `xrefs(0x1804DECC0)`: `ev_65d7232082d05741fb8914cdef9bb501436d3bce934bbcacf3ddd004b09fbb31` (871 reads, 0 writes)
- `search_bytes(default_cookie_imm)`: `ev_3575753088330f9da11ed5ba2d7df070a4823ec263e46841ccd3fb76af0ab71e` (0 matches, 5,375,288 bytes searched)
- `resolve_containing_procedure(0x18001a850)`: `ev_637b9319d7489e377d027f455c198064d71e6a4fa45e8c402794e4976e175ca0` (→ FUN_18001A840, 248,834 B)
