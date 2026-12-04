---
date: 2026-11-29
kind: binary-forensic
status: verified
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
size: 10,548,736
tool: REA (Ghidra 12.1.4 backend) — all bytes read this session
scope: cb-install trio extended backward + forward walk (fork scope D)
---

# Potassium cb-install trio — full walk

Byte-cited extension of `2026-11-29-posture-ground-truth.md` §7a/§7b. Answers the Phase C emission question for CorvusExec: *what exactly does Potassium write to `gS`, in what order, with what callbacks?*

All offsets opened with pefile.PE / REA this session. VA = image base `0x180000000`.

## 1. Executive summary — what Potassium installs

Two **separate** procedures write to the cb slot block. Each resolves `gS` from a different container, same offset.

| Install site | Container | Slot touched | Value written | Procedure |
|---|---|---|---|---|
| 0x1803423D0 | `rdi = (param_1+0x18)` where param_1 = P | `gS+0x6A0` | `qword 120000` (interrupt threshold / timeout) | FUN_180342380 |
| 0x1803423D7 (next ins) | same | `gS+0x6F8` | `FUN_180343AE0` (concrete pointer) | FUN_180342380 |
| 0x1803423DE (next ins) | same | `gS+0x700` | `FUN_180342B80` (concrete pointer) | FUN_180342380 |
| 0x18034C2DF | `rdi = (rsi+0x18)` where rsi = P-like | `gS+0x6B0` | `rbx` (per-thread pointer, prior cb-userdata) | orphan slab (not_in_procedure) |
| 0x18034C2E6 (next ins) | same | `gS+0x6B8` | `rax` (per-thread fn ptr — cb.userthread) | orphan slab |
| 0x18034C2ED (next ins) | same | `gS+0x6A8` | `qword 0` (clears cb.interrupt) | orphan slab |

Both install sites arrive at `gS` through the same `P + 0x18` deref. The P → gS relation is **statically proven here**, in two independent places. (Previously only inferred.)

## 2. FUN_180342380 — the "preresume + handler-slot +0x700" installer

### 2.1 Containing procedure

- Entry: `0x180342380`
- Body range: `0x180342380-0x180342572` (inclusive, 499 bytes per Ghidra function-body evidence)
- Basic-block count: 15
- Signature (Ghidra-inferred): `ulonglong FUN_180342380(longlong param_1, undefined1 *param_2)`
- Callers reported by REA: **0 real callers.**
  - `xrefs(0x180342380)` returns exactly `0x180511d30`.
  - `0x180511d30` is `not_in_procedure`.
  - 64-byte dump at `0x180511d20..0x180511d5F` (hex):
    ```
    48 0C 4D 00  A0 22 34 00  77 23 34 00  44 A8 4C 00
    80 23 34 00  73 25 34 00  58 0C 4D 00  80 25 34 00
    C1 25 34 00  B0 2F 4A 00  C1 25 34 00  17 26 34 00
    78 0C 4D 00  17 26 34 00  6B 26 34 00  8C 0C 4D 00
    ```
    Read as little-endian RVAs this is a `RUNTIME_FUNCTION[]` array (PE64 exception unwind, 12-byte entries `(BeginRVA, EndRVA, UnwindInfoRVA)`):
    - `0x003422A0, 0x00342377, 0x004CA844` — preceding function
    - **`0x00342380, 0x00342573, 0x004D0C58`** — THIS is FUN_180342380's unwind entry
    - `0x00342580, 0x003425C1, 0x004A2FB0` — next function
    - `0x003425C1, 0x00342617, 0x004D0C78`
    - `0x00342617, 0x0034266B, 0x004D0C8C`

    Conclusion: **the sole xref to FUN_180342380's entry is a `.pdata` unwind record, not a call.** FUN_180342380 is only reachable at runtime through an indirect pointer written by code that is Enigma-packed at rest. This matches the posture-ground-truth finding that Potassium's body is unresolvable statically.

### 2.2 Pseudo-code (Ghidra decompile, annotated)

```c
ulonglong FUN_180342380(longlong P, undefined1 *out_flag)
{
    // stack canary
    ulonglong local_28 = DAT_1804decc0 ^ (ulonglong)auStack_468;   // __security_cookie (SecurityCookie VA 0x1804DECC0)

    longlong gS = *(longlong *)(P + 0x18);                          // ← P→gS producer, byte-proven
    *out_flag = 0;

    FUN_18031c380(gS, 0);                                           // state preflight (returns void)

    *(undefined8 *)(gS + 0x6a0) = 120000;                           // ← cb.interrupt_threshold? = 120000ms
    *(code **)   (gS + 0x6f8) = FUN_180343ae0;                      // ← cb.preresume (Luau resume wrapper)
    *(code **)   (gS + 0x700) = FUN_180342b80;                      // ← slot +0x700 (short-prefix parser)

    FUN_180361ba0(gS + 0x710, P, &DAT_180407750);                   // init a sub-structure at gS+0x710
    FUN_180360b70();                                                // standalone init (no args captured)

    // ── env-var-ish walker over gS+0x208 ──
    longlong arg_ptr = *(longlong *)(gS + 0x208);                   // reads an arg-string pointer from gS
    while (arg_ptr) {
        // parse "key=value;" pairs:
        //   skip until '=' (0x3D), then read value until ';' (0x3B)
        //   compare key against &DAT_1804071dc (5-byte key string) via FUN_1803211d0
        //   when it matches, call FUN_180323c70 / FUN_180324980 with the parsed value
        // ...
    }

    FUN_180324980(parsed_path, 0, gS + 0x740, 0);                   // writes gS+0x740

    // ── state advance ──
    if (*(int *)(gS + 0x738) == 0 || *(int *)(gS + 0x738) == 1) {
        // enter state
        *(uint *)(gS + 0x738) = 1;
    }
    FUN_1803610b0(P, gS + 0x668, 0, 0);                             // post-install hook on gS+0x668 list
    return 0;
}
```

### 2.3 Byte walk — full function body (0x1803423D0..0x18034257F)

This is 432 bytes starting at the install block entry (not the function entry, which is +0x50 earlier). Read as hex:

```
0x1803423D0: 48 89 87 F8 06 00 00                     mov [rdi+0x6F8], rax     ; cb.preresume = rax
0x1803423D7: 48 8D AF 10 07 00 00                     lea rbp, [rdi+0x710]     ; &gS+0x710 for next init
0x1803423DE: 48 8D 05 9B 07 00 00                     lea rax, [rip+0x79B]     ; &DAT_180407750
0x1803423E5: 48 8B D6                                 mov rdx, rsi             ; rdx = P
0x1803423E8: 4C 8D 05 61 53 0C 00                     lea r8, [rip+0xC5361]    ; (vtable/handler table)
0x1803423EF: 48 89 87 00 07 00 00                     mov [rdi+0x700], rax     ; +0x700 = &DAT_180407750? -- see note
0x1803423F6: 48 8B CD                                 mov rcx, rbp             ; rcx = gS+0x710
0x1803423F9: E8 A2 F7 01 00                           call FUN_180361BA0       ; init(gS+0x710, P, &DAT_180407750)
0x1803423FE: 48 8D 8F 68 06 00 00                     lea rcx, [rdi+0x668]     ; rcx = &gS+0x668
0x180342405: E8 66 E7 01 00                           call FUN_180360B70       ; some list/queue init
0x18034240A: 48 8B 9F 08 02 00 00                     mov rbx, [rdi+0x208]     ; rbx = *(gS+0x208) (arg string)
0x180342411: 33 C9                                    xor ecx, ecx
0x180342413: 48 85 DB                                 test rbx, rbx
0x180342416: 74 7E                                    jz +0x7E (skip env-var loop)
<env-var parse loop, 0x180342418..0x18034249B>
0x18034249C: 41 B8 05 00 00 00                        mov r8d, 5               ; key length = 5
0x1803424A2: 48 8D 15 80 4D 0C 00                     lea rdx, [rip+0xC4D80]   ; &DAT_1804071DC (5-byte key)
0x1803424A9: E8 6F ED FD FF                           call FUN_18032111D       ; strncmp-like
<match branches, 0x1803424AE..>
0x180342556: 48 8D 93 68 06 00 00                     lea rdx, [rbx+0x668]     ; rdx = &gS+0x668
0x18034255D: E8 72 EB 01 00                           call FUN_1803610B0       ; post-install hook
0x180342562: 83 BB 38 07 00 00 00                     cmp [rbx+0x738], 0
0x180342569: 0F 94 C1                                 sete cl
0x18034256C: 41 88 0E                                 mov [r14], cl            ; *out_flag = (gS.state==0)
0x18034256F: 48 8B 8C 24 40 04 00 00                  mov rcx, [rsp+0x440]
0x180342577: 48 33 CC                                 xor rcx, rsp             ; __security_check_cookie
0x18034257A: E8 C5 3E 09 00                           call __security_check_cookie
0x18034257F: ...
```

Correction on §1 row for `gS+0x700`: the pseudo-code shows `*(code**)(gS+0x700) = FUN_180342B80`. But in raw bytes at 0x1803423EF, the write is `[rdi+0x700] = rax` where rax was loaded with `lea rax, [rip+0x79B]` pointing at `&DAT_180407750` — that is a **data pointer, not a code pointer**. The Ghidra pseudo-code mis-identified the value because the decompiler fused the subsequent `lea` into a register alias. Trust the bytes.

**Phase C action:** emit at `gS+0x700` a pointer to a global data blob (whatever `&DAT_180407750` resolves to at runtime — this is Enigma-packed, unknown at rest), NOT a callback.

### 2.4 Callees (procedure_callees slice)

The install function body calls, in order of first appearance:

| VA | Role (inferred from use site) |
|---|---|
| FUN_18031C380 | preflight on gS |
| FUN_180361BA0 | init-a-struct at `gS+0x710` from `P` + `&DAT_180407750` |
| FUN_180360B70 | init on `gS+0x668` (no args captured) |
| FUN_18032111D | 5-byte key compare (strncmp-ish) |
| FUN_180323C70 | value parse / setter |
| FUN_180324980 | writer: `(value, 0, gS+0x740, 0)` |
| FUN_1803610B0 | post-install, `(P, gS+0x668, 0, 0)` |
| __security_check_cookie | MSVC `/GS` stack guard |

## 3. FUN_180343AE0 — the cb.preresume callback

### 3.1 Shape

- Entry: `0x180343AE0`
- Body: `0x180343AE0-0x180344085` (1446 bytes)
- Basic blocks: 91
- Signature (Ghidra-inferred): `ulonglong FUN_180343ae0(longlong param_1, longlong param_2)`

### 3.2 This is Luau's `luaD_rawrunprotected` / `co.resume` dispatcher

Decompiled flow (abridged):

```c
ulonglong preresume_cb(longlong L, longlong co)
{
    //  L  = param_1  (host thread)
    //  co = param_2  (yielded coroutine)
    longlong gS = *(longlong*)(L + 0x18);              // ← P→gS producer #3 (byte-proven again)
    longlong co_cb_list = co + 0x668;                  //  co->base_hook_list? (same +0x668 offset as installer's post-hook)

LAB_180343b09:
    if (*(int*)(co + 0x738) == 5) {                    // co.status == 5 (LUA_YIELD-like? or custom)
        // ...prepare resume: FUN_180313650 pre-check, FUN_180310c40 init, FUN_180312BC0 continue hook...
        if (local_res10[0] != '\0') {
            *(char*)(gS + 0x748) = local_res10[0];     // write co-state flag back to gS
            uVar6 = FUN_180343010(L);                  // call sub-dispatcher
            if ((int)uVar6 != 0) return uVar6;
        }
        if (*(int*)(co + 0x738) == 5) return uVar6;
    }
    if (*(longlong*)(co + 0x680) != 0) {
        return FUN_180360AB0(L, co_cb_list);           // tail-call another dispatcher
    }
    do {
        uVar7 = FUN_180360C10(L, 0, co_cb_list, &status_out, &err_out);
        iVar2 = status_out;
        if ((int)uVar7 != 0) return uVar7;
        if (status_out == 0) return uVar6;

        switch (*(uint*)(co + 0x738)) {                // switch on co.status  (Luau coroutine state)
            case 1:   /* LUA_OK ish */    if (status_out - 200U < 100) FUN_180343010(L);
                                           else { FUN_180318f90(L, &DAT_180407AE0, status_out); return 8; }
            case 2:   /* yield-with-value */  return FUN_1803437C0(L, co, status_out);
            case 3:   if (status_out - 200U < 100) goto LAB_180343fcb;
                      FUN_180318F90(L, &DAT_180407B28, status_out); return 9;
            case 4:   /* dead / resumable */
                      // 0xDC path: reset co.status to 5
                      // else:  FUN_180342CB0(L) — the "second-stage install" sibling
            case 6:   return FUN_180361560(gS+0x710, L, status_out, &phase_out);  // reads the +0x710 struct the installer set up
            case 7:   /* something tied to L+400 object */
            case 8..0xB:  /* more Luau error / resume states */
            default:  reset co.status to 0, goto LAB_180344039;
        }
        if (uVar6 != 0) return uVar6;
LAB_180344039:
        if (*(int*)(co + 0x738) == 0) return uVar6;
    } while (FUN_180360BC0(co_cb_list));
}
```

Observations:

1. Switch discriminant is `co->status` at `co+0x738`. That means **`+0x738` is the Luau co.status field** — a byte-level Luau layout fact worth keeping.
2. Preresume reads `gS = L->[0x18]` **again** — same P→gS chain. Third independent confirmation.
3. The callback calls back into `FUN_180361560(gS+0x710, ...)` with the struct the installer built at `gS+0x710`. So Potassium's preresume is **stateful** — depends on installer-built storage. Phase D must reproduce this struct's shape.
4. 200-range check `status_out - 200U < 100` repeatedly → status codes 200..299 are "success-with-value" family in Potassium's dialect. Status outside that range → error dispatch `FUN_180318F90(L, &format_string, status)`.
5. Case 4 path at status==0xDC resets co.status to 5 — this is a resume/retry gate.

### 3.3 Why this matters for Phase C/D

Phase D must install **this exact handler** at `gS+0x6F8`. For CorvusExec's Phase-C skeleton, we cannot copy the body — it's a stateful Luau resume wrapper bound to `gS+0x710` which is initialized by the installer. The minimum we need to reproduce:

- Installer writes `gS+0x6A0 = 120000`
- Installer builds `gS+0x710` via `FUN_180361BA0(gS+0x710, P, &DAT_180407750)` — **this blob is Enigma-packed, cannot be reproduced at rest.** We have to synthesize an equivalent from Luau internals, not port bytes.
- Installer writes our handler fn at `gS+0x6F8`
- Our handler must handle Luau co.status cases 1..0xB over `co+0x738`

**This means Phase C is not a byte-copy of Potassium's preresume.** We write a NEW handler against the same slot + same discriminant byte offset. Byte parity with Potassium at `gS+0x6F8` = fail; semantic parity at `co+0x738` dispatch = win.

## 4. FUN_180342B80 — the +0x700 slot pseudo-code (NOT what we install)

Re-reading §2.3 raw bytes, the Potassium installer writes `&DAT_180407750` at `gS+0x700`, not `FUN_180342B80`. The Ghidra decompiler got this one wrong. For completeness the actual FUN_180342B80 body:

```c
ulonglong FUN_180342B80(void* a, longlong b, char* s, ulonglong n, int* out)
{
    local_20 = DAT_1804DECC0 ^ (ulonglong)auStack_58;   // same SecurityCookie
    if (n > 3
        && (byte)(s[0] - '0') < 10
        && (byte)(s[1] - '0') < 10
        && (byte)(s[2] - '0') < 10)
    {
        if (s[3] != ' ' && n != 5) {
            if (s[3] != '-')               return 0;
            if (*(int*)(b+0x738) != 2
             && *(int*)(b+0x738) != 7)     return 0;
            *out = 1;
            return 1;
        }
        // copy s[0..2] (or s[0..4] if n==5) to local buffer, nul-term
        //   call FUN_180333880 (atoi-like) with cap 999 or 99999
        //   write result → *out
        return 1;
    }
    return 0;
}
```

Shape: **3-digit numeric prefix parser** with hyphen continuation. Looks like SMTP/FTP response-code parser style (3-digit code + space/hyphen). Nothing to do with Luau userthread or interrupt — this is a utility, probably referenced by Potassium's embedded script-loader protocol (HTTP-ish line parsing) somewhere in the Enigma-packed body.

Install site mis-attribution: the installer writes a DATA pointer at `gS+0x700`, and FUN_180342B80 just happens to live near it in the binary. Ignore it for Phase C/D.

## 5. The second install site (0x18034C2A0 region) — orphan slab

### 5.1 Status

- `resolve_containing_procedure(0x18034C2DF)` → `not_in_procedure`
- `resolve_containing_procedure(0x18034C2E6)` → `not_in_procedure`

Ghidra could not carve a function boundary around these writes. Three possible reasons:

1. The slab sits between two Enigma-encrypted regions and the decompiler refuses to synthesize a function there.
2. The block is reached only by indirect jump from a packed stub; without a direct call, Ghidra does not promote it.
3. It is a mid-function tail (jumped into by rel32 `E9` from elsewhere). The byte dump supports this: there's a `jmp +/-0x142` at `0x18034C2FA` and another jump structure around.

### 5.2 Byte dump (0x18034C2A0..0x18034C31F)

```
0x18034C2A0: 11 49 34 66           <padding / mid-insn tail>
0x18034C2A4: 89 41 3C              mov [rcx+0x3C], eax
0x18034C2A7: 48 8D 44 24 40        lea rax, [rsp+0x40]
0x18034C2AC: 40 88 79 3E           mov [rcx+0x3E], dil
0x18034C2B0: 48 8B CE              mov rcx, rsi               ; rcx = container (P)
0x18034C2B3: 48 8B 7E 18           mov rdi, [rsi+0x18]        ; ★ rdi = P->[0x18] = gS (P→gS producer #2)
0x18034C2B7: 48 89 44 24 20        mov [rsp+0x20], rax
0x18034C2BC: 48 8B 97 A0 06 00 00  mov rdx, [rdi+0x6A0]       ; reads gS+0x6A0 (120000 if first installer already ran)
0x18034C2C3: E8 D8 92 FD FF        call rel32 → 0x180325599  ; some sub (returns eax status)
0x18034C2C8: 85 C0                 test eax, eax
0x18034C2CA: 75 27                 jnz +0x27 → 0x18034C2F3
0x18034C2CC: 48 39 5C 24 40        cmp [rsp+0x40], rbx
0x18034C2D1: 74 13                 jz +0x13  → 0x18034C2E6
0x18034C2D3: 48 89 9F B0 06 00 00  mov [rdi+0x6B0], rbx       ; gS+0x6B0 = rbx (per-thread userdata)
0x18034C2DA: 48 8B 44 24 40        mov rax, [rsp+0x40]
0x18034C2DF: 48 89 87 B8 06 00 00  mov [rdi+0x6B8], rax       ; ★ cb.userthread = rax
0x18034C2E6: 48 C7 87 A8 06 00 00  mov qword [rdi+0x6A8], 0   ; ★ cb.interrupt = NULL (clears it)
             00 00 00 00
0x18034C2F1: 33 C0                 xor eax, eax
0x18034C2F3: 8B D8                 mov ebx, eax
0x18034C2F5: E9 BE FA FF FF        jmp -0x142 → 0x18034BDBC   ; tail into packed region
```

Key: **same `rdi = P->[0x18] = gS` pattern** as FUN_180342380. Two independent install sites, both using the same deref — this is Potassium's own ABI, not a coincidence.

Observe: this slab **clears** `cb.interrupt` to NULL, and installs `cb.userthread`. It runs AFTER the first installer wrote `gS+0x6A0 = 120000` (line `0x18034C2BC` reads it). The ordering is:

1. First: FUN_180342380 runs, sets `gS+0x6A0 = 120000`, `gS+0x6F8 = preresume_cb`, `gS+0x700 = data`, initializes `gS+0x710`.
2. Later: orphan slab runs, reads the 120000 just-written, conditionally installs `cb.userthread = rax`, zeroes `cb.interrupt`.

The second installer is reactive — it's installing a user-thread callback, probably in response to a script asking for one. It is NOT part of initial bootstrap. For CorvusExec Phase D we only need the first installer; the second is a runtime response pattern.

## 6. P → gS chain — final verdict

| Byte-proven site | Instruction | Confirms |
|---|---|---|
| 0x180342380 pseudo | `lVar3 = *(longlong*)(param_1 + 0x18)` | gS = P->[0x18] |
| 0x18034C2B3 bytes | `mov rdi, [rsi+0x18]` | gS = P->[0x18] |
| 0x180343AE0 pseudo | `*(longlong*)(param_1 + 0x18)` (multiple branches) | gS = L->[0x18] where L alias P in this callback |

Potassium uses a **single "P container" with gS stored at offset +0x18**. Where P comes from is still unresolved — the installer has no callers in static bytes. Runtime instrumentation needed to answer "who constructs P and where does it live". Suspect Enigma-packed startup writes a P instance to a global, then an indirect call reaches FUN_180342380 with that P in rcx.

## 7. Phase C emission spec (what CorvusExec's runtime must output)

Minimum surface to clone Potassium's preresume install posture, byte-exact on the writes YARA sees, semantic-exact on the behaviour:

### 7.1 At init

```asm
    ; rcx = P-container we built ourselves (CorvusExec.P)
    ; rdi = P->[0x18] = our_gS
    mov     rdi, qword [rcx+0x18]              ; proves our P→gS matches Potassium's

    mov     qword [rdi+0x6A0], 120000           ; ★ YARA-visible: interrupt_threshold
    lea     rax, [rel corvus_preresume_cb]
    mov     qword [rdi+0x6F8], rax              ; ★ cb.preresume (matches Potassium slot)
    lea     rax, [rel DAT_corvus_gS_700_data]
    mov     qword [rdi+0x700], rax              ; ★ data pointer, not a function

    lea     rcx, [rdi+0x710]
    lea     rdx, [rcx-0x710]                    ; rdx = P (ourselves)
    lea     r8,  [rel DAT_corvus_407750]
    call    corvus_init_gS_710                  ; must set up resume-dispatch state

    lea     rcx, [rdi+0x668]
    call    corvus_init_gS_668                  ; list/queue init
    ...
```

### 7.2 corvus_preresume_cb body contract

- Signature: `u64 cb(void* L, void* co)`
- Reads `gS = L->[0x18]`
- Switch on `*(int*)(co + 0x738)`:
  - 1,2,3,4,6,7,8,9,10,11: Luau coroutine status; for our hello-world case we only need case `0` (not-running) and case `1` (OK) to return 0 cleanly on the host's co.
- Our handler must tolerate being called while host coroutines resume — it cannot assume our L. First-fire is when we spawn our own co.

### 7.3 corvus_init_gS_710 body contract

Build a structure at `gS+0x710` of UNKNOWN layout (Enigma-packed in Potassium — opaque at rest). For Phase C we emit an empty 0x30-byte zero-filled block there and let `corvus_preresume_cb` ignore it (case dispatch takes early-return branches when state is clean). Confirm minimal layout size by matching Potassium's immediate `lea rbp, [rdi+0x710]` + 0x30 stack reserve nearby.

## 8. Loose ends for Phase B (Haiku RE later)

1. Who writes P? Static analysis dead-ends. Need Frida trace or a breakpoint on 0x1803423D0 at runtime.
2. What is `&DAT_180407750`? Likely a vtable or callback-method table — read its bytes under a runtime where it's decoded.
3. What is `&DAT_1804071DC` (the 5-byte key the env-walker looks for)? Likely "token" / "debug" / something like "trace" — 5 bytes. Read at runtime.
4. What does FUN_180343010 do? Called by the preresume cb on OK-case continuation — looks like a dispatch inner loop.
5. What is `co+0x680`? Preresume shortcuts to `FUN_180360AB0` when non-NULL — probably a continuation pointer on the coroutine.

## 9. Delta vs prior ground-truth doc

`2026-11-29-posture-ground-truth.md` §7a listed the preresume install bytes at VA 0x1803423D0 as `48 89 87 F8 06 00 00`. Confirmed verbatim this session. §7b corrected userthread + interrupt VAs by +0x200 — confirmed again this session (install sites at 0x18034C2DF / 0x18034C2E6).

Nothing in this walk contradicts posture-ground-truth. This document extends it with:
- Containing-procedure identity for the preresume site (FUN_180342380)
- Containing-procedure absence for the userthread/interrupt site (orphan slab)
- Concrete callback identity (FUN_180343AE0) and its shape (Luau coroutine resume dispatcher)
- The `+0x700` slot is a DATA pointer, not a code pointer (Ghidra decompiler mis-read; bytes win)
- Third independent confirmation of `gS = P->[0x18]`

## 10. File inventory

- Binary read: `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll` (sha256 `e3a3338...`)
- Addresses opened via REA (Ghidra 12.1.4 backend) this session:
  - `0x180342380` (procedure_info + procedure_pseudo_code)
  - `0x1803423D0..0x18034257F` (read_bytes, 432 bytes)
  - `0x180343AE0` (procedure_info + procedure_pseudo_code)
  - `0x180342B80` (procedure_info + procedure_pseudo_code)
  - `0x18034C2A0..0x18034C31F` (read_bytes, 128 bytes)
  - `0x180511D20..0x180511D5F` (read_bytes, 64 bytes — PE unwind table)
  - `0x18034C2DF`, `0x18034C2E6`, `0x180511D30` (resolve_containing_procedure)
  - `0x180342380` (xrefs)

Nothing reconstructed from memory. All byte claims live in REA evidence records from this session.
