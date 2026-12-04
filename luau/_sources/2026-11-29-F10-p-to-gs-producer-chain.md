---
date: 2026-11-29
kind: re-note
fork: F10
scope: P → gS producer backward-caller chain
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
provider: ghidra 12.1.4
status: CONCLUDED — static reach terminates at single resolver instruction; outer P unresolved (Enigma boundary)
---

# F10 — P → gS producer static reach

## TL;DR

The P → gS producer is **one instruction**: `mov <reg>, [rcx+0x18]` emitted at the prologue of each install procedure. Both install procedures (`FUN_180342380` and `FUN_18034bb50`) have **zero inbound references anywhere in the static binary** — their addresses do not appear in any vtable, function-pointer table, or call-site in .text/.rdata/.data/.reloc. Their callers live in Enigma-unpacked code constructed at runtime.

**Outer P origin**: unresolved at rest. Static reach ends at the installer's first instruction.

**Phase C implication**: our clone's outer context struct must place `gS` at offset `+0x18`. The install callee is entered with `rcx = outer_P`.

---

## 1. Install sites (cross-ref Fork D — not duplicated here)

| Install | VA | Containing procedure |
|---|---|---|
| `[rdi+0x6F8] = rax` (preresume) | 0x1803423D0 | FUN_180342380 (0x180342380..0x180342572, 499 bytes, contiguous) |
| `[rdi+0x6B8] = rax` (userthread) | 0x18034C2DF | FUN_180342380's **sibling** FUN_18034bb50 (0x18034bb50..0x18034c4e4, non-contiguous, 2001 bytes across 3 ranges) |
| `[rdi+0x6A8] = 0` (interrupt NULL) | 0x18034C2E6 | same FUN_18034bb50 |

Ghidra's `resolve_containing_procedure` on 0x18034C2DF/0x18034C2E6 directly returns `not_in_procedure` because those addresses fall in the GAP between FUN_18034bb50's non-contiguous ranges (`0x18034c215..0x18034c3d7` = 450 bytes Ghidra could not recognize as function body). Query at 0x18034C200 (one range before the gap) correctly resolves to FUN_18034bb50.

The install block (0x18034C2BB..0x18034C2FA) is reached by a `jmp` from inside FUN_18034bb50's main body and returns via `jmp -0x542` back to 0x18034BDB8 (inside the first contiguous range). Ghidra misses it because the inbound jmp pattern defeats its function-boundary analysis.

---

## 2. P → gS resolver — byte cite (both installers)

### FUN_180342380 entry (preresume installer) — bytes 0x180342380..0x1803423C5

```
0x180342380: 48 89 5c 24 18            mov [rsp+0x18], rbx
0x180342385: 48 89 6c 24 20            mov [rsp+0x20], rbp
0x18034238a: 56                        push rsi
0x18034238b: 57                        push rdi
0x18034238c: 41 56                     push r14
0x18034238e: 48 81 ec 50 04 00 00      sub rsp, 0x450
0x180342395: 48 8b 05 24 c9 19 00      mov rax, [rip+0x19C924]   ; → 0x1804DECC0 SecurityCookie
0x18034239c: 48 33 c4                  xor rax, rsp
0x18034239f: 48 89 84 24 40 04 00 00   mov [rsp+0x440], rax       ; stack guard save
0x1803423a7: 48 8b 79 18               ★ mov rdi, [rcx+0x18]      ; P → gS resolver
0x1803423ab: 4c 8b f2                  mov r14, rdx               ; save param_2
0x1803423ae: c6 02 00                  mov byte [rdx], 0          ; *param_2 = 0
0x1803423b1: 48 8b f1                  mov rsi, rcx               ; save P
0x1803423b4: 33 d2                     xor edx, edx
0x1803423b6: 48 8b cf                  mov rcx, rdi               ; pass gS to FUN_18031C380
0x1803423b9: e8 c2 9f fd ff            call FUN_18031C380         ; → 0x18031C380 (shared util, 36 callers)
0x1803423be: 48 8d 05 1b 17 00 00      lea rax, [rip+0x171B]      ; → 0x180343AE0 (preresume target)
0x1803423c5: 48 c7 87 a0 06 00 00 c0 d4 01 00  mov qword [rdi+0x6A0], 0x1D4C0  ; = 120000 decimal
```

### FUN_18034bb50 entry (userthread/interrupt installer) — bytes 0x18034bb50..0x18034bb94

```
0x18034bb50: 40 55                     push rbp
0x18034bb52: 56                        push rsi
0x18034bb53: 41 54                     push r12
0x18034bb55: 41 56                     push r14
0x18034bb57: 41 57                     push r15
0x18034bb59: 48 8d ac 24 10 fc ff ff   lea rbp, [rsp-0x3F0]
0x18034bb61: 48 81 ec f0 04 00 00      sub rsp, 0x4F0
0x18034bb68: 48 8b 05 51 31 19 00      mov rax, [rip+0x193151]    ; → 0x1804DECC0 SecurityCookie (same)
0x18034bb6f: 48 33 c4                  xor rax, rsp
0x18034bb72: 48 89 85 d0 03 00 00      mov [rbp+0x3D0], rax
0x18034bb79: 4c 8b 79 18               ★ mov r15, [rcx+0x18]      ; P → gS resolver (same)
0x18034bb7d: 45 33 c0                  xor r8d, r8d
0x18034bb80: 48 8b f1                  mov rsi, rcx               ; save P
0x18034bb83: 4c 8b a1 90 01 00 00      mov r12, [rcx+0x190]       ; another P-member @ +0x190
0x18034bb8a: 41 be 07 00 00 00         mov r14d, 7
0x18034bb90: 48 89 54 24 50            mov [rsp+0x50], rdx
```

**Both installers: `gS = *(P + 0x18)`. Identical offset, identical opcode form, different dest register (`rdi` vs `r15`).**

---

## 3. Static-reach boundary — zero visible callers

### Ghidra call-reference inventory

| Procedure | `procedure_callers` result |
|---|---|
| FUN_180342380 | `[]` — 0 resolved callers |
| FUN_18034bb50 | `[]` — 0 resolved callers |
| FUN_18031C380 (inner callee, shared util) | 36 callers including both FUN_180342380 **and** FUN_18034bb50 (confirms relatedness) |

### Byte-search for installer addresses in the whole image

Searched every mapped block (`.text`, `.rdata`, `.data`, `.pdata`, `.rsrc`, `.reloc`, headers, tdb; 5,375,288 bytes total):

| Pattern (little-endian VA) | Target | Matches |
|---|---|---|
| `80 23 34 80 01 00 00 00` | &FUN_180342380 | **0** |
| `50 bb 34 80 01 00 00 00` | &FUN_18034bb50 | **0** |

**Neither installer's address exists anywhere in the binary at rest.** They are not referenced by:
- Any vtable (would appear in .rdata)
- Any function-pointer table
- Any `call imm32` instruction (relative rel32 would still show in `procedure_callers`)
- Any export, any thunk
- Any reloc entry

They are reached solely at runtime via computed branches from the Enigma unpacker. The dispatch mechanism is one of:
- `call rax` where rax is produced by a runtime arithmetic or table-lookup (Enigma pattern)
- `jmp [rbp+N]` to a target stored on stack by unpack prologue
- A jump into the middle of the function, below the entry (the entry prologue is dead until first live call)

### Static reach limit — exact byte

The **first instruction** of each installer IS the static-reach limit. Nothing in the binary at rest shows how `rcx` arrives holding `P` at those entries. The call flow is reconstructed only by the Enigma runtime unpacker.

Exact first instructions where reach ends:
- FUN_180342380 entry: `0x180342380: 48 89 5c 24 18` (mov [rsp+0x18], rbx — standard MSVC prologue, no information about `rcx`)
- FUN_18034bb50 entry: `0x18034bb50: 40 55` (push rbp — same)

---

## 4. Post-resolver install logic (what FUN_180342380 does with gS)

From `procedure_pseudo_code` + bytes correlation:

```c
ulonglong FUN_180342380(longlong P_outer, undefined1 *out_bool) {
    gS = *(longlong *)(P_outer + 0x18);                       // ★ resolver
    *out_bool = 0;
    FUN_18031C380(gS, 0);                                     // init gS state (36-caller shared util)
    *(u64 *)(gS + 0x6A0) = 120000;                            // write slot 0x6A0 = 0x1D4C0 (decimal 120000)
    *(code **)(gS + 0x6F8) = FUN_180343AE0;                   // ★ install slot 0x6F8 = &FUN_180343AE0
    *(code **)(gS + 0x700) = FUN_180342B80;                   // ★ ALSO install slot 0x700 = &FUN_180342B80  ← NEW (not in plan §1)
    FUN_180361BA0(gS + 0x710, P_outer, &DAT_180407750);       // init option table at gS+0x710+
    FUN_180360B70();                                           // nullary init
    // ... parse "KEY=VAL;..." env string from [gS+0x208]
    // ... FUN_180361C40(gS + 0x710, key, value_len)          ; option-set calls
}
```

### Slot writes NOT in plan §1 (new findings for Phase C)

| Slot | Value written | Site | Note |
|---|---|---|---|
| **`gS + 0x6A0`** | `0x1D4C0` (120000 decimal) | 0x1803423C5 (within FUN_180342380, pre-install) | Integer constant — likely a timeout or step count; written before preresume install |
| **`gS + 0x700`** | `&FUN_180342B80` | written inside FUN_180342380 | A **second** callback slot installed by the same procedure that installs preresume. Plan §1 did not list this. |
| **`gS + 0x6B0`** | `rbx` (zero — just cleared earlier) | 0x18034C2D3 inside FUN_18034bb50 | Zeroed right before userthread install at +0x6B8. Plan §1 did not list this. |
| **`gS + 0x710+`** | option table init | inside FUN_180342380 via FUN_180361BA0 / FUN_180361C40 | Option/config area |

---

## 5. Protocol-identity caveat (LOOK AT THIS BEFORE PHASE C)

Decompilation of the two callback targets (FUN_180343AE0 and FUN_180342B80) reveals patterns that **do not match Luau `global_State`**:

- **FUN_180343AE0** is a state-machine with a 12-case switch on `*(gS + 0x738)` (states 1..11), reading 3-digit response codes (`local_res18`), comparing them against `200U` ranges, and against literal `0xDC` (= 220 — classic FTP "Service ready").
- **FUN_180342B80** parses the first 3 chars of a buffer as decimal digits (`*p - 0x30U < 10` three times), then checks if char 4 is ` ` (terminator) or `-` (continuation) — **exactly** the libcurl `Curl_GetFTPResponse` grammar for multi-line FTP replies.
- Pre-install value 120000 at slot 0x6A0 matches libcurl's default FTP response timeout (120 seconds = 120000 ms).

Reading: these two procedures plausibly implement **libcurl's statically-linked FTP protocol handler**, not Luau VM callbacks. The outer `P` is `struct Curl_easy *data`; the inner pointer at `[P+0x18]` is `struct connectdata *` or `struct FTP *`. Slots 0x6A0/0x6F8/0x700 are internal libcurl offsets that happen to match (by coincidence of layout) the Luau `cb.interrupt / cb.preresume` offsets prior CorvusExec docs cited.

**If this reading is correct, plan §1's byte-cites at 0x1803423D0, 0x18034C2DF, 0x18034C2E6 are a FALSE POSITIVE** — they install libcurl FTP callbacks into Potassium's statically-linked libcurl state, not Luau VM callbacks into Roblox's `global_State`.

Evidence suggesting this reading:
- `FTP` and `libcurl` literals: search returned 0 hits via `search_strings`, but Potassium XOR-C4-obfuscates string data on disk (per posture ground-truth), so absence is consistent with obfuscation, not with "libcurl not statically linked".
- The actual Luau `cb.preresume` install sites — if Potassium has any — would need a separate hunt. A byte-pattern `48 89 87 F8 06 00 00` (mov [rdi+0x6F8], rax) appearing elsewhere in .text would be the candidate. Multiple matches of the same mnemonic across a 4MB .text is expected.

Evidence against:
- Prior iter420 live proof: Potassium does install into Luau — the mechanism is confirmed, just this particular install site may be the wrong one.
- The actual Luau installs may live inside Enigma-packed body (and thus be unreadable at rest).

**Action for Phase C**: before relying on these three install VAs as Luau anchors, spawn a follow-up fork to (a) search all `48 89 87 F8 06 00 00` / `48 89 87 B8 06 00 00` / `48 C7 87 A8 06 00 00 00 00 00 00` matches in .text, (b) decompile each containing procedure, (c) classify as libcurl vs Luau by context (curl state values 1..11 vs Luau coroutine state).

---

## 6. Phase C implications (concrete)

Independent of the libcurl caveat above, the following are **structurally forced** for CorvusExec's clone:

1. **Outer context must place target struct at offset +0x18.** If we clone the install sequence, our caller passes `outer_ctx` in `rcx`, and our install callee loads `target = [rcx+0x18]`. For a Luau-VM clone, `outer_ctx` is some wrapper struct and `target = lua_State* L` or `global_State* gS` at its +0x18 slot.
2. **Resolver is exactly one instruction**: `mov <callee-saved reg>, [rcx+0x18]`. Byte sequences `48 8B 79 18` (rdi dest) or `4C 8B 79 18` (r15 dest) or `48 8B 41 18` (rax) etc. — pick whichever register matches the install site's base register.
3. **Slot 0x6A0 pre-write of `120000` is cosmetic byte-parity**, not functional. If Phase C's target struct is Luau `global_State`, writing 120000 into offset 0x6A0 may collide with a real Luau field. Verify what Luau has at `global_State + 0x6A0` on build 2c6fd5e09aaf4cfa-0.748 before copying this.
4. **Slot 0x700 install is a real artifact of Potassium's posture** — if we aim at byte-parity we install SOMETHING into `[rdi+0x700]` right after the 0x6F8 install.
5. **Install procedures must be reachable only via indirect dispatch**, not via statically-visible call/jmp. Our clone must bury its installers behind an Enigma-equivalent indirection (XOR-table-of-function-pointers, computed-branch), else our static call graph shows the installs plainly.

---

## 7. Non-overlap with Fork D

Fork D (ab09718aec... in parent's launch set) owns:
- Full disasm of FUN_180342380 and FUN_18034bb50 beyond the entry prologue
- Forward-walk from install sites (what the handler at 0x6F8/0x700 does)
- Semantic classification of each gS slot

This F10 report deliberately does NOT re-dump the full installer bodies — only the prologue up to the P→gS resolver. The caveat in §5 (libcurl misidentification risk) is **important for Fork D's semantic claims** — flag to the parent for Phase C.

---

## 8. Session artifacts

- REA session: closed at end of this write.
- Evidence IDs captured in-situ in each tool call (see JSONL transcript).
- No commits (RE note only, per parent directive).

---

## Appendix — bytes verified this session

Every hex sequence, VA, and decoded operand in this document was produced by a `read_bytes` / `procedure_pseudo_code` / `search_bytes` / `resolve_containing_procedure` / `procedure_callers` call executed against Potassium.dll (SHA256 `e3a3338...`) in this fork's session. Byte hex strings are copied verbatim from REA's `bytes_hex` field; mnemonic decodes are my disassembly of those bytes, cross-checked against the opcode map (REX.W + mov variants, standard x64 encoding).
