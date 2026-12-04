# G3 — outer P struct field map (Potassium.dll BUILD-A)

Binary: `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll`
SHA256 `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233` (prefix matches brief), imagebase `0x180000000`, REA provider Ghidra 12.1.4.
Evidence: `ev_f3c2ba6b0c5b365789b0c7b2297ec20e3140703cc4ea5570eb294da2af2db276` (FUN_180342380), `ev_15d546d3a2e874004ac286985c90b3f40bebe8041be57f77d3fa8545caa34e03` (FUN_18034bb50).

Every access below is byte-cited from the `read_function_instructions` listing of that VA in this session.

## Register roles (verified from the listings)

**FUN_180342380 (preresume)**
- `0x1803423b1 MOV RSI, RCX` → `RSI = P` for the whole body (RSI never reassigned).
- `0x1803423a7 MOV RDI, [RCX+0x18]` → `RDI = gS`.
- `RBP = RDI+0x710` (`0x1803423d7`), `R14 = RDX` (`0x1803423ab`, output-bool pointer).

**FUN_18034bb50 (userthread + interrupt)**
- `0x18034bb80 MOV RSI, RCX` → `RSI = P` for the whole body.
- `0x18034bb79 MOV R15, [RCX+0x18]` → `R15 = gS`.
- `0x18034bb83 MOV R12, [RCX+0x190]` → `R12 = Q` (second struct, see sidecar).
- `RBX`, `RDI` reused as gS / data pointers after reloading `RBX = [RSI+0x18]` (`0x18034bc93`, `0x18034bcc9`, `0x18034c1c0`, `0x18034c3f7`, `0x18034c44d`); these are gS accesses, not P.

## Outer P field table (union of both installers)

| Offset | Width | Reads (VA) | Writes (VA) | Semantic (inferred) |
|---|---|---|---|---|
| +0x018 | qword | 0x1803423a7, 0x18034249d, 0x1803424e7, 0x180342528 (preresume); 0x18034bb79, 0x18034bc93, 0x18034bcc9, 0x18034bf06, 0x18034c1c0, 0x18034c3f7, 0x18034c44d (userthread) | none | `gS` pointer (Luau global_State). Known from F10. |
| +0x0C8 | qword | 0x18034c0a0 (`MOV RAX,[RSI+0xc8]`) | 0x18034be30 (`MOV [RSI+0xc8],RDX`, RDX=[P+0x11f0]); 0x18034be60 (`MOV [RSI+0xc8],RDX`, RDX=[RDI+0x5c]) | Installer-maintained counter/limit. Written from P+0x11f0 on one branch and from a per-script datum on the other; read back at 0x18034c0a0 and compared at 0x18034c0aa against P+0xd8. |
| +0x0D8 | qword | 0x18034c07d (`MOV RDX,[RSI+0xd8]`), 0x18034c0aa (`CMP [RSI+0xd8],RAX`) | 0x18034c094 (`MOV [RSI+0xd8],RDX`, RDX = old + RCX) | Running byte/offset accumulator, RMW-advanced in the chunk path. |
| +0x108 | qword | none | 0x18034be17 (`MOV [RSI+0x108],RAX`, RAX=0 — NULL-write); 0x18034c02b (`ADD [RSI+0x108],R14`); 0x18034c087 (`ADD [RSI+0x108],RCX`) | Byte cursor / consumed-count accumulator. Zeroed at entry of the mode-2 path and advanced by the chunk readers. |
| +0x190 | qword (ptr) | 0x18034bb83 (`MOV R12,[RCX+0x190]`); 0x18034bd... none on P | none on P (the pointer itself is never reassigned) | Pointer to sub-struct Q (sidecar below). Dereferenced unconditionally at 0x18034bbe1 (`CMP dword [R12],0`) with no NULL check. Caller MUST supply non-null. |
| +0x11F0 | qword (signed) | 0x18034bbaa (`CMP qword [RCX+0x11f0],R8`, JGE taken if ≥0); 0x18034be26 (`MOV RDX,[RSI+0x11f0]`) | none | Signed count/limit. At entry, if `byte[P+0x1401] != 0` AND value < 0 → error path `MOV EAX,0x37` (0x18034bbbd). Read as the source value for P+0xc8 on the mode-0 branch. |
| +0x1240 | qword (ptr) | 0x180342496 (`MOV RCX,[RSI+0x1240]`) | none | `const char*` string pointer. Preresume reads `*(ptr+1)` (INC RCX; CMP byte [RCX],0 at 0x1803424a4) — if that byte is 0 it takes a default path (0x180362540 with size 0x401, buffer `RSP+0x30`). **UNVERIFIED** exact meaning of the `+1` skip and what 0x180362540 fills: callee not read. |
| +0x1401 | byte | 0x18034bb9a (`CMP byte [RCX+0x1401],R8B`, R8=0); 0x18034be1e (`CMP byte [RSI+0x1401],AL`, AL=0); 0x18034c123 (`CMP byte [RSI+0x1401],0`) | none | Boolean mode flag. Gates the `+0x11f0` sign check (entry), selects the `+0xc8` source on the mode-0 path, and selects a flag/ordinal on the mode-2 path (0x18034c156 / 0x18034c165: writes `0xc0000000` vs `0x80000000` to a local, read as a desired-access dword). |
| +0x1420 | qword | none | 0x18034bec8 (`MOV [RSI+0x1420],RDX`) — conditional on `byte[P+0xa0e] != 0` (0x18034be90) | Timestamp-like value computed from `[RDI+0x48]` via a magic-multiply (0x18034be9d–0x18034bec5). Installer-written, conditional. |
| +0x0A0E | byte | 0x18034be90 (`CMP byte [RSI+0xa0e],0`) | none | Boolean enable flag gating the +0x1420 write. Set by caller. |

Also: P is passed in `RCX`/`RDX` to these calls from the installers (callee P-field accesses NOT read in this pass):
- preresume: `0x1803423f9 CALL 0x180361ba0` (RDX=P), `0x18034250b CALL 0x180319360` (RCX=P), `0x180342531 CALL 0x1803610b0` (RCX=P), `0x180342 4de CALL 0x180324980` (uses P-derived RCX/RBX).
- userthread: `0x18034bcac`, `0x18034bcea`, `0x18034be37`, `0x18034be8b`, `0x18034bf1f`, `0x18034bf54`, `0x18034bd37 (0x18034c640)`, `0x18034c09b (0x18032fbd0)`, `0x18034c421`, `0x18034c45d`, `0x18034c1db`, `0x18034c1e2`, `0x18034c1a3`.

These callees may touch more P fields. Full struct extent is therefore a **lower bound**, see Size below.

## Q sidecar — `[P+0x190]` target (for completeness)

| Offset | Width | Reads (VA) | Writes (VA) | Semantic |
|---|---|---|---|---|
| Q+0x00 | dword | 0x18034bbe1 (`CMP dword [R12],0`), 0x18034bd55 (`MOV EAX,[R12]`, DEC, `CMP EAX,5`, jump table 0x18034bd64–0x18034bd7d) | 0x18034bd22 (`MOV dword [RAX],1` — RAX=Q); 0x18034c495 (`MOV [RAX],R14D`) | State/mode dword; 6-way jump table on values 1..6. Dispatch-entry state, reset to 1 on the success path. |
| Q+0x08 | qword (ptr) | 0x18034c0f6 (`MOV RCX,[RAX+8]`) | none | `const char*` string; strlen-loop to cap 0x400 (CMP RDI,0x400 at 0x18034c110). |
| Q+0x10 | word | none | 0x18034bdde (`MOV word [R12+0x10],AX`, AX=[RDI+0x1c]) | Sub-value copied from a per-script datum. |
| Q+0x12 | word | 0x18034c3ee (`MOVZX ECX, word [RAX+0x12]`) | 0x18034be0f (`MOV word [R12+0x12],AX`, AX=[RDI+0x2a]) | Sub-value copied from a per-script datum. |
| Q+0x14 | dword | 0x18034bdb0 (`MOV EBX,[R12+0x14]`) | many: 0x18034bd85/bd97 (0x4e/0x9), 0x18034beda/beec (0x4e/0x9), 0x18034be6c (0x8), 0x18034c3d7 (0x19), 0x18034c04e (0x38), 0x18034bff3 (EBX), 0x18034c017 (EAX) | Status / error code dword (the value read back at 0x18034bdb0 and returned as failure at 0x18034bdba). |

## Size and layout

- Highest accessed offset in P: **+0x1420 qword write** (`0x18034bec8`), so struct size **≥ 0x1428**.
- Lowest/highest offsets confirmed in the two installers: +0x18 .. +0x1420.
- Full size is **UNVERIFIED** beyond 0x1428: the callees listed above receive P and were not read in this pass.

## C-style struct (observed fields only)

```c
// P = outer struct passed in RCX to FUN_180342380 and FUN_18034bb50.
// Size >= 0x1428 (lower bound, UNVERIFIED beyond).
struct Q;                         // sidecar, see table above
struct gS;                        // Luau global_State

struct P {
    uint8_t   _unk_000[0x018];    // no access in either installer (UNVERIFIED: callees may read)
    gS*       gs;                 // +0x018  caller sets, qword read   (0x1803423a7, 0x18034bb79)
    uint8_t   _unk_020[0x0A8];
    uint64_t  f_0c8;              // +0x0C8  installer writes (0x18034be30, 0x18034be60), read 0x18034c0a0
    uint8_t   _unk_0d0[0x008];
    uint64_t  f_0d8;              // +0x0D8  installer RMW (0x18034c094), read 0x18034c07d/0x18034c0aa
    uint8_t   _unk_0e0[0x028];
    uint64_t  f_108;              // +0x108  installer zeroes (0x18034be17) + ADD (0x18034c02b, 0x18034c087)
    uint8_t   _unk_110[0x080];
    Q*        q;                  // +0x190  caller sets, must be non-null (deref at 0x18034bbe1)
    uint8_t   _unk_198[0x876];    // 0x198..0xA0D, no access observed
    uint8_t   f_a0e;              // +0xA0E  caller sets, read 0x18034be90
    uint8_t   _unk_a0f[0x7E1];    // 0xA0F..0x11EF, no access observed
    int64_t   f_11f0;             // +0x11F0 caller sets, signed read (0x18034bbaa, 0x18034be26)
    uint8_t   _unk_11f8[0x048];
    const char* f_1240;           // +0x1240 caller sets, const char* (0x180342496)
    uint8_t   _unk_1248[0x1B9];
    uint8_t   f_1401;             // +0x1401 caller sets, bool mode flag (0x18034bb9a, 0x18034be1e, 0x18034c123)
    uint8_t   _unk_1402[0x01E];
    uint64_t  f_1420;             // +0x1420 installer writes conditionally (0x18034bec8)
    uint8_t   _unk_1428[0x000];   // size >= 0x1428 (UNVERIFIED beyond)
};
```

Padding was recomputed so every named field sits at its byte-cited offset (gs 0x18, f_0c8 0xC8, f_0d8 0xD8, f_108 0x108, q 0x190, f_a0e 0xA0E, f_11f0 0x11F0, f_1240 0x1240, f_1401 0x1401, f_1420 0x1420, end 0x1428).

## Caller-set vs installer-set

**Caller must set before calling the installer** (read by installer, not written):
- `+0x018` gS (both installers, qword)
- `+0x190` Q* non-null (userthread installer dereferences unconditionally, `0x18034bbe1`)
- `+0x1240` const char* (preresume, `0x180342496`) — `(ptr+1)` must be readable
- `+0x11F0` signed qword (userthread, `0x18034bbaa`, `0x18034be26`)
- `+0x1401` bool (userthread, three reads)
- `+0x0A0E` bool (userthread, `0x18034be90`)

**Installer writes** (caller need not pre-set, but the value is observed afterward):
- `+0x0C8`, `+0x0D8`, `+0x108` (both zeroed and RMW-advanced in userthread path)
- `+0x1420` (conditional on +0xA0E)

## Phase D instruction for corvus_external

Construct struct P with these fields before calling the runtime cb-install entry:
1. `P.gs` (+0x018) = gS pointer.
2. `P.q` (+0x190) = a valid non-null Q (Q+0x00 dword state, Q+0x08 const char*, Q+0x10/+0x12 words, Q+0x14 dword status) — allocate and zero before the call.
3. `P.f_1240` (+0x1240) = valid `const char*`; ensure `ptr[1]` is readable.
4. `P.f_11f0` (+0x11F0) = signed qword; must be ≥0 unless `P.f_1401 == 0`.
5. `P.f_1401` (+0x1401) = bool mode flag, set per the target mode.
6. `P.f_a0e` (+0xA0E) = bool enable for the +0x1420 write.
7. Allocate the struct at least 0x1428 bytes, zero-init, then set the fields above.
8. Do not pre-set `+0x0C8`, `+0x0D8`, `+0x108`, `+0x1420` — the installer owns them.

## Ambiguities marked UNVERIFIED

- Full struct size beyond 0x1428: callees 0x180361ba0, 0x180319360, 0x1803610b0, 0x180324980, 0x18034c640, 0x18034c5a0, 0x1803255a0, 0x18032fba0/fbd0/fbe0 receive P and were NOT read.
- Meaning of the `+1` skip at +0x1240 and the 0x180362540 default-buffer fill.
- Whether bytes at +0x000..+0x017 or the gaps are read by callees.
- P+0x0A0E sits in an otherwise-unaccessed region between two known fields; treat as observed-only.

## Limitations

- Only the two installer bodies were read. Callee P accesses are out of scope for this G3 pass.
- Ghidra instruction text, not Hopper; offsets are exact, semantics are inferred.
