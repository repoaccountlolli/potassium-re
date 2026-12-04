---
date: 2026-11-30
fork: F145
scope: identify REAL Luau cb.preresume handler body (post-F31 falsification of FUN_180343AE0)
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
status: FINDING — no static cb.preresume install in Potassium.dll at rest
---

# F145 — Real Luau preresume handler body

## TL;DR

**There is NO static `mov [reg+0x6F8], rax` site in Potassium.dll that installs `cb.preresume`.** All 8 occurrences of the byte pattern `48 89 ?? F8 06 00 00` (REX.W mov qword [ModRM+disp32 base+0x6F8], rax) are coincidence hits:

- 5 sites: `[rbp+0x6F8]` — stack-local temp slot in CryptoPP state buffers (F24-aligned)
- 1 site: `[rdi+0x6F8]` — std::string `_Myres.data` pointer inside embedded class field at parent-struct offset 0x6F8
- 2 sites: `[rbx+0x6F8]`, `[rdi+0x6F8]` — libcurl SMTP state-machine init that **also** writes a 3-digit-SMTP-code-parser function pointer to `[reg+0x700]`

**Plan §1 line 30 (`cb.preresume install @ 0x1803423D0`) is falsified in full.** F31 already showed FUN_180343AE0 is libcurl SMTP; F145 shows the **sibling** site in FUN_180344710 (line labeled as site 8 in the fork pool) is **also libcurl SMTP**, co-locating SMTP code parsing with the state-struct init that happens to land at offset +0x6F8.

## Enumeration

Search pattern: `48 89 ?? F8 06 00 00`  (mov qword [rreg+0x6F8], rax, REX.W, any ModRM base reg)

8 hits (reproduced from parent fork pool; `search_bytes` re-ran this session confirmed the same count):

| # | VA | Containing fn | Operand | Classification |
|---|---|---|---|---|
| 1 | 0x180001b48 | FUN_1800019a0 | `[rbp+0x6F8]` | stack-local, 10-byte imm64 juggle → crypto S-box init |
| 2 | 0x180074920 | FUN_1800700b0 | `[rbp+0x6F8]` | stack-local, 10-byte imm64 juggle (same shape) |
| 3 | 0x18008a411 | FUN_180077b10 | `[rbp+0x6F8]` | stack-local in F24's crypto-heavy proc, const `0xCFE639510E30B300` reappears → CryptoPP constant |
| 4 | 0x180109450 | FUN_180106310 | `[rbp+0x6F8]` | stack-local, paired with `[rbp+0x6F0]` and `[rsp+0x20]` / `[rsp+0x30]` juggle |
| 5 | 0x180121ff8 | FUN_180121e30 | `[rdi+0x6F8]` | **MSVC std::string SSO slot** inside an embedded `std::string` field at parent-struct offset +0x6F8..+0x707 (see §2) |
| 6 | 0x180167971 | FUN_180163280 | `[rbp+0x6F8]` | stack-local, paired with `[rbp+0x6F0]` and `[rbp+0x880]` juggle |
| 7 | 0x1803423d0 | FUN_180342380 | `[rdi+0x6F8]` | **libcurl SMTP** (F31 pre-existing finding) |
| 8 | 0x18034474e | FUN_180344710 | `[rbx+0x6F8]` | **libcurl SMTP** (F145 new — see §3) |

## §1. Stack-local sites (1, 2, 3, 4, 6) — not cb slots

Byte-cited example at site 1 (0x180001b30..0x180001b57, 40 bytes):

```
48 b8 bf d0 a7 f5 d7 30 2d ca          mov rax, 0xCA2D30D7F5A7D0BF   ; 10-byte imm64 const
48 89 85 e0 09 00 00                    mov [rbp+0x9E0], rax
48 8b 85 e0 09 00 00                    mov rax, [rbp+0x9E0]
48 89 85 f8 06 00 00                    mov [rbp+0x6F8], rax          ; <-- hit
48 b8 4b a5 3d cf 52 8e fe 0c          mov rax, 0x0CFE8E52CF3DA54B   ; next 10-byte imm64 const
48 89 85 e0 09 00 00                    mov [rbp+0x9E0], rax
```

Shape: load 64-bit obfuscated constant into `rax` via REX.W + imm64, store to one stack slot, read back, store to another. This is **not callback install** — rbp is the frame pointer, callback tables don't live on the stack, and the constants aren't code pointers (no LEA-RIP source).

Site 3 has identical shape with F24's CryptoPP marker constant `0xCFE639510E30B300` appearing twice in the 48-byte read window. Sites 2, 4, 6 share the same imm64-through-rax-to-stack idiom.

## §2. Site 5 — std::string SSO slot

Byte-cited at 0x180121fe0..0x18012200f (48 bytes):

```
c6 87 dc 06 00 00 01                    mov byte [rdi+0x6DC], 1
c7 87 e0 06 00 00 ff ff ff ff          mov dword [rdi+0x6E0], 0xFFFFFFFF
0f 11 87 e8 06 00 00                    movups [rdi+0x6E8], xmm0           ; zero 16 bytes
48 89 b7 f8 06 00 00                    mov [rdi+0x6F8], rsi               ; <-- hit (data ptr)
48 c7 87 00 07 00 00 0f 00 00 00       mov qword [rdi+0x700], 0xF         ; capacity = 15 (SSO threshold)
88 87 e8 06 00 00                       mov byte [rdi+0x6E8], al           ; first char of inline buffer
```

This is the exact MSVC `std::string` (`std::basic_string<char>`) layout written field-by-field:
- `+0x6E8`: 16-byte inline/heap buffer union (SSO)
- `+0x6F8`: pointer (either SSO ptr or heap ptr)
- `+0x700`: capacity (SSO threshold = 15 for char = 0xF)
- `+0x6DC`, `+0x6E0`: owning-object metadata just before the string field

The embedded string lives at parent-struct offset +0x6E8 — the +0x6F8 slot is the string's internal data pointer, not a Luau callback.

## §3. Site 8 — libcurl SMTP (new falsification)

FUN_180344710 prologue at 0x180344710..0x18034475F (80 bytes I read), decoded:

```
0x180344710: 48 89 5c 24 08             mov [rsp+8], rbx               ; __fastcall callee-save
0x180344715: 48 89 74 24 10             mov [rsp+0x10], rsi
0x180344719: 48 89 7c 24 18             mov [rsp+0x18], rdi
0x18034471e: 41 56                      push r14
0x180344720: 48 83 ec 20                sub rsp, 0x20                  ; shadow space
0x180344724: 48 8b 59 18                mov rbx, [rcx+0x18]            ; rbx = arg_struct->field_0x18
0x180344728: 4c 8b f2                   mov r14, rdx
0x18034472b: c6 02 00                   mov byte [rdx], 0
0x18034472e: 48 8b f9                   mov rdi, rcx
0x180344731: 33 d2                      xor edx, edx
0x180344733: 48 8b cb                   mov rcx, rbx
0x180344736: e8 44 7c fd ff             call rel32 → 0x18031C37F
0x18034473b: 48 8d 05 4d 41 00 00       lea rax, [rip+0x414D] = 0x180348890   ; handler A
0x180344742: 48 c7 83 a0 06 00 00 c0 d4 01 00  mov qword [rbx+0x6A0], 0x1D4C0 ; 120,000 — looks like TIMEOUT_MS
0x18034474d: ↓ (next instr starts here)
0x18034474e: 48 89 83 f8 06 00 00       mov [rbx+0x6F8], rax           ; <-- site 8 (installs handler A)
0x180344755: 33 d2                      xor edx, edx
0x180344757: 48 8d 05 72 0f 00 00       lea rax, [rip+0xF72] = 0x1803456D0    ; handler B
0x18034475e: 48 8b cb                   mov rcx, rbx
0x180344761: 48 89 83 00 07 00 00       mov [rbx+0x700], rax           ; installs handler B at +0x700
```

Two handlers are installed at `[rbx+0x6F8]` and `[rbx+0x700]`. Handler B at **0x1803456D0** decides it:

```
0x1803456d0: 4c 89 44 24 18             mov [rsp+0x18], r8
0x1803456d5: 48 83 ec 28                sub rsp, 0x28
0x1803456d9: 49 83 f9 03                cmp r9, 3                      ; len >= 3?
0x1803456dd: 76 52                      jbe +0x52                      ; too short → fail
0x1803456df: 41 0f b6 00                movzx eax, byte [r8]           ; buf[0]
0x1803456e3: 2c 30                      sub al, 0x30                   ; '0'
0x1803456e5: 3c 09                      cmp al, 9                      ; digit?
0x1803456e7: 77 48                      ja +0x48
0x1803456e9: 41 0f b6 40 01             movzx eax, byte [r8+1]         ; buf[1]
0x1803456ee: 2c 30                      sub al, 0x30
0x1803456f0: 3c 09                      cmp al, 9
0x1803456f2: 77 3d                      ja +0x3D
0x1803456f4: 41 0f b6 40 02             movzx eax, byte [r8+2]         ; buf[2]
0x1803456f9: 2c 30                      sub al, 0x30
0x1803456fb: 3c 09                      cmp al, 9
0x1803456fd: 77 32                      ja +0x32
0x1803456ff: 41 80 78 03 20             cmp byte [r8+3], 0x20          ; buf[3] == ' '
0x180345704: 75 2b                      jne +0x2B
0x180345706: 41 b8 e7 03 00 00          mov r8d, 0x3E7                 ; = 999
0x18034570c: 48 8d 54 24 48             lea rdx, [rsp+0x48]
0x180345711: 48 8d 4c 24 40             lea rcx, [rsp+0x40]
0x180345716: e8 65 e1 fe ff             call rel32 → 0x180333880       ; strtoul-like
0x18034571b: 85 c0                      test eax, eax
0x18034571d: 75 12                      jne +0x12
0x18034571f: 8b 44 24 48                mov eax, [rsp+0x48]            ; parsed int
0x180345723: 48 8b 4c 24 50             mov rcx, [rsp+0x50]
0x180345728: 89 01                      mov [rcx], eax
0x18034572a: b0 01                      mov al, 1
0x18034572c: 48 83 c4 28                add rsp, 0x28
0x180345730: c3                         ret
```

Handler B's shape = **three-digit numeric prefix + space**, bounded to 999, parsed to int, stored. That is **SMTP/FTP/HTTP response-code parsing** ("250 OK", "354 Start input", "550 Not found"). The companion `0x1D4C0` constant at `[rbx+0x6A0]` is 120000 — matches libcurl's `CURLOPT_FTP_RESPONSE_TIMEOUT_MS` default in several SDK ports.

**FUN_180344710 is the libcurl SMTP/FTP response-dispatcher init.** The `[rbx+0x6F8]`/`[rbx+0x700]` slots belong to libcurl's `struct SMTP` / `struct Curl_easy` extension table, not to Luau `global_State::cb`.

## §4. Why Handler A at 0x180348890 is also not Luau preresume

First 128 bytes of 0x180348890 (the function `[rbx+0x6F8]` stores):

```
40 53 55 57 41 54 41 56                 push rbx; push rbp; push rdi; push r12; push r14
48 83 ec 78                             sub rsp, 0x78
48 8b 05 1f 64 19 00                    mov rax, [rip+0x19641F]        ; __security_cookie
48 33 c4                                xor rax, rsp
48 89 44 24 60                          mov [rsp+0x60], rax
45 33 f6                                xor r14d, r14d
48 8d aa 68 06 00 00                    lea rbp, [rdx+0x668]           ; rbp = arg2 + 0x668
48 8b da                                mov rbx, rdx
48 8b f9                                mov rdi, rcx
4c 89 74 24 38                          mov [rsp+0x38], r14
4c 39 75 18                             cmp [rbp+0x18], r14            ; [rdx+0x680] == 0 ?
74 0d                                   je +0xD
48 8b d5                                mov rdx, rbp
e8 e4 81 01 00                          call rel32 → 0x180350AB2
e9 fb 0b 00 00                          jmp +0xBFB                     ; big state switch
```

Signature `(rcx, rdx)` on first look matches Luau `void preresume(lua_State* L, lua_State* co)`. But:
1. The handler reads `[rdx+0x668]` and `[rdx+0x680]`. Luau `lua_State` is ~104 bytes end-to-end in 0.748; these offsets point far past its end. On Luau structs these reads are an out-of-bounds trap, not a legal field access.
2. The handler also reads `[rdi+0x1410]` later in the body — `lua_State` has no such field, nor does `global_State`.
3. The handler's companion at +0x700 parses SMTP codes.

The (rcx, rdx) convention is `__fastcall`'s first two args in Windows x64; it is not a Luau-exclusive signature. Handler A is libcurl's **SMTP state-transition executor** — the big jump table (`jmp +0xBFB`) dispatches on connection-state read from the Curl_easy struct at +0x668/+0x680.

## §5. Conclusion

- **Plan §1 line 30 (0x1803423D0 as cb.preresume install) — FALSIFIED (F31).**
- **Fallback hypothesis "site 8 at 0x18034474E is the real cb.preresume install" — FALSIFIED (F145).**
- **No static site in Potassium.dll installs `cb.preresume`.** The real install must live in code generated/decoded at runtime, or Potassium uses a different Luau hook (e.g., `userthread`, `interrupt`, or a direct `L->status` scheduler poll) that F145's `+0x6F8` pattern did not cover.

### What this means for Plan §1 cb-install port

Phase D ("cb-install chain port") cannot ground its reproduction on 0x1803423D0 / 0x18034C2DF / 0x18034C2E6 — those VAs are **all** libcurl SMTP coincidence hits in the same proc neighborhood (FUN_180342380 and FUN_180344710). The posture-match target in Plan §2 remains valid, but the **primitive-match** target in Plan §1 has no byte-cited source in Potassium.dll at rest.

### Suggested next-step scopes (parent-owned, not this fork's)

- **F146 — enumerate `[reg+0x6B8]` sites (cb.userthread).** Same byte shape, different displacement (`48 89 ?? B8 06 00 00`). If `userthread` has a non-libcurl install site, that's the real install primitive to port.
- **F147 — enumerate `[reg+0x6A8]` NULL-writes (cb.interrupt=0).** Byte shape `48 C7 ?? A8 06 00 00 00 00 00 00`. Co-located with a `+0x6B8` write within one proc would triangulate the cb-install.
- **F148 — enumerate LEA of handler → indirect-pointer store via `.data` lookup.** Potassium may install via `mov [some_global_table+idx*8], rax` instead of a direct struct-relative store.
- **F149 — reconsider whether Potassium installs cb.preresume at all.** If userthread + interrupt alone are enough for its scheduler, preresume may be unused.

### Files cited this session

- `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll` (SHA256 `e3a3338...`) — opened read-only, bytes at 0x180001b30, 0x180074908, 0x18008a3f8, 0x180109438, 0x180121fe0, 0x180167958, 0x180344710, 0x180344738, 0x180348890, 0x1803456D0.
- `C:\Users\dasti\Desktop\CorvusExec\.claude\worktrees\multilayer-bypass-4bc5e0\Plans\2026-11-29-potassium-copy-pivot.md` (plan under correction).
