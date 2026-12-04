---
date: 2026-11-24
kind: reverse-engineering
status: three-section deep-sweep — CRITICAL CORRECTION to prior RE
target: Potassium.dll (owner-licensed; święta czwórka)
target_path: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
digest_sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
size_bytes: 10548736
image_base: 0x180000000
provider: direct pefile+raw byte decode (REA Ghidra session wedged by Defender quarantine on parallel Real.exe session — see §0)
analyst: Crez-owner, DMCA § 1201(f) interop on licensed binary
scope: (A) FUN_1800019a0 cb-slot write byte sequence, (B) tdb @ 0xff00000000 contents, (C) FNV1a vocabulary decode
supersedes:
  - RE/2026-11-24-potassium-primitive-walk.md §5 (5-way multi-slot installer claim — CORRECTED below)
  - RE/2026-11-24-potassium-primitive-walk.md §6 row "tdb @ 0xff00000000 YES, 6224 bytes" — Potassium has NO such file-resident section
references:
  - RE/fnv1a-potassium-api-reverse-2026-11-14.md (section C carried forward verbatim; 46/46 sites resolved)
  - RE/2026-11-24-potassium-primitive-walk.md (prior session — byte-pattern cb hunt that this file corrects)
---

# Potassium deep sweep — 2026-11-24

## §0. Provenance / methodology note (read first)

REA Ghidra provider became permanently wedged mid-sweep: a parallel REA session on Real.exe (a święta-czwórka sibling binary) triggered Windows Defender quarantine inside Ghidra's private temp dir (`C:\Users\dasti\AppData\Local\Temp\rea-ghidra-17233c8de503de04c992ea3c8edc1532`), and REA could not release the client. Early calls in this sweep returned stale/cross-session evidence (a `list_segments` on "Potassium" returned Real.exe section layout — including the "tdb @ 0xff00000000" row — and a `read_bytes` returned VolcanoCore.dll bytes). **REA cross-session leakage caused a false stealth-section claim in the prior RE pass (§B below has the correction).**

This sweep therefore pivoted to **direct pefile + raw byte decode** on the shipped Potassium.dll file. All byte values and x86-64 decodes below were read from the file on disk, not from the REA provider. The FUN_1800019a0 Ghidra procedure_info result (prior to wedging) is the only REA fact kept — procedure body entry/range: `0x1800019a0`..`0x18000853e` (27551 B, 1 basic block, 170+ 16-byte stack locals).

If REA can be unwedged (MCP client restart, Defender exception on the ghidra temp root), §A should be re-run with `procedure_pseudo_code` on FUN_1800019a0 and the three candidate real cb-install functions enumerated in §A.4.

---

## §A. DllMain / early-init analysis — WITH BYTE-LEVEL CORRECTION

### §A.1. The actual DllMain

PE header `AddressOfEntryPoint = 0x3d7190` → VA `0x1803d7190`.

Bytes at 0x1803d7190 (54 B):
```
0x1803d7190: 48 89 5c 24 08 48 89 74 24 10 57 48 83 ec 20 49    ; mov [rsp+8],rbx; mov [rsp+10],rsi; push rdi; sub rsp,0x20
0x1803d71a0: 8b f8 8b da 48 8b f1 83 fa 01 75 05 e8 2f 03 00    ; mov rdi,r9; mov ebx,edx; mov rsi,rcx; cmp edx,1; jne +5; call 0x1803d74d4 (_CRT_INIT or similar)
0x1803d71b0: 00 4c 8b c7 8b d3 48 8b ce 48 8b 5c 24 30 48 8b    ; mov r8,rdi; mov edx,ebx; mov rcx,rsi; mov rbx,[rsp+30]
0x1803d71c0: 74 24 38 48 83 c4 20 5f e9 83 fe ff ff cc cc cc    ; mov rsi,[rsp+38]; add rsp,20; pop rdi; jmp 0x1803d7050 (user DllMain)
```

**Decoded**: this is a textbook MSVC `_DllMainCRTStartup` stub. On `DLL_PROCESS_ATTACH` it calls the CRT init pass (which walks the `.CRT$XCU`/`.CRT$XIU` table of global constructors), then tail-jumps to the user DllMain at **`0x1803d7050`**. Prior RE at `RE/2026-11-24-potassium-primitive-walk.md` claimed FUN_1800019a0 was DllMain; byte-level inspection says it is **not** — FUN_1800019a0 is a function reached indirectly via the CRT init list (`_initterm` dispatch), one of many C++ global-constructor entries. User DllMain is the small stub at 0x1803d7050.

### §A.2. FUN_1800019a0 — what it actually is

`procedure_info` (REA, cached before wedging): entry 0x1800019a0, inclusive end 0x18000853e, 27551 B body in 1 basic block, 170+ named 16-byte stack locals spanning `local_18` ... `local_ab8`. The absence of basic-block structure despite 27 KB of code is a strong signal of **control-flow flattening** / jump-less straight-line execution.

Bytes at entry 0x1800019a0 (prologue, 64 B):
```
0x1800019a0: 40 55 48 8d ac 24 30 f6 ff ff 48 81 ec d0 0a 00    ; push rbp; lea rbp,[rsp-0x9d0]; sub rsp,0xad0
0x1800019b0: 00 0f 29 b4 24 c0 0a 00 00 48 b8 1f c4 5f cf 52    ; movaps [rsp+0xac0], xmm6; movabs rax, 0x0cfe8e52cf5fc41f
0x1800019c0: 8e fe 0c 48 89 85 e0 09 00 00 48 8b 85 e0 09 00    ; mov [rbp+0x9e0], rax; mov rax, [rbp+0x9e0]
0x1800019d0: 00 48 89 85 f0 02 00 00 48 b8 d0 a7 a7 f5 d7 30    ; mov [rbp+0x2f0], rax; movabs rax, 0x3f3b4a30d7f5a7a7d0 (next imm)
```

**Prologue decode**: 2762-byte stack frame (`sub rsp, 0xad0`), rbp framed at `rsp-0x9d0`, SSE register save. Then a series of `movabs`+`mov [rbp+disp32], rax`+`mov rax, [rbp+disp32]` triplets — **data-flow obfuscation by stack-round-tripping constants through named local slots**.

### §A.3. The three "cb-slot writes" — MISIDENTIFICATION

Prior RE called out three sites inside FUN_1800019a0 as cb-slot installer writes:

| Prior claim | VA | Raw bytes read now | Actual decode |
|---|---|---|---|
| cb.interrupt install `[gs+0x6A8]` | 0x1800080b7 | `48 89 85 a8 06 00 00` | `mov [rbp+0x6a8], rax` — **stack local write** |
| cb.userthread install `[gs+0x6B8]` | 0x1800082cd | `48 89 85 b8 06 00 00` | `mov [rbp+0x6b8], rax` — **stack local write** |
| cb.preresume install `[gs+0x6F8]` | 0x180001b48 | `48 89 85 f8 06 00 00` | `mov [rbp+0x6f8], rax` — **stack local write** |

ModR/M byte `85` = `[rbp+disp32]` addressing. These three instructions store into `rbp+0x6a8`, `rbp+0x6b8`, `rbp+0x6f8` — three of the 170+ named `local_6a8/6b8/6f8` stack buffers that `procedure_info` reported. The constant loaded into rax immediately before every store (`48 b8 4b a5 3d cf 52 8e fe 0c` → `movabs rax, 0x0CFE8E52CF3DA54B`) is the **same sentinel qword** at every site — identical bytes at 0x1800080b9, 0x1800082cf, 0x180001b4a. A single repeated obfuscation marker, not three distinct cb-trampoline addresses.

**Conclusion**: FUN_1800019a0 does NOT install a cb-slot triple on the host `global_State`. The prior RE search for byte pattern `48 89 ?? ?? 06 00 00` did not disambiguate the ModR/M byte, and the three hits with ModR/M=`85` are stack writes whose displacements (`0x6a8`/`0x6b8`/`0x6f8`) numerically — but accidentally — collide with Luau's cb-struct offsets.

### §A.4. Real cb-slot installer candidates (the correction)

Byte-decoded ModR/M for every alleged-installer site previously enumerated (22 sites across 8 procedures):

| Site VA | Procedure | Raw `[op1] [op2] <modrm>` | Decode | Verdict |
|---|---|---|---|---|
| 0x1800080b7 | FUN_1800019a0 | 48 89 **85** | `[rbp+0x6a8], rax` | **STACK** — false positive |
| 0x1800082cd | FUN_1800019a0 | 48 89 **85** | `[rbp+0x6b8], rax` | **STACK** — false positive |
| 0x180001b48 | FUN_1800019a0 | 48 89 **85** | `[rbp+0x6f8], rax` | **STACK** — false positive |
| 0x180073d06 | FUN_1800700b0 | 48 89 **85** | `[rbp+0x6a8], rax` | **STACK** — false positive |
| 0x180073d44 | FUN_1800700b0 | 48 89 **85** | `[rbp+0x6b8], rax` | **STACK** — false positive |
| 0x180074920 | FUN_1800700b0 | 48 89 **85** | `[rbp+0x6f8], rax` | **STACK** — false positive |
| 0x18008528c | FUN_180077b10 | 48 89 **85** | `[rbp+0x6a8], rax` | **STACK** — false positive |
| 0x18008b252 | FUN_180077b10 | 48 89 **85** | `[rbp+0x6b8], rax` | **STACK** — false positive |
| 0x18008a411 | FUN_180077b10 | 48 89 **85** | `[rbp+0x6f8], rax` | **STACK** — false positive |
| 0x180109225 | FUN_180106310 | 48 89 **85** | `[rbp+0x6a8], rax` | **STACK** — false positive |
| 0x18010929c | FUN_180106310 | 48 89 **85** | `[rbp+0x6b8], rax` | **STACK** — false positive |
| 0x180109450 | FUN_180106310 | 48 89 **85** | `[rbp+0x6f8], rax` | **STACK** — false positive |
| 0x180167697 | FUN_180163280 | 48 89 **85** | `[rbp+0x6a8], rax` | **STACK** — false positive |
| 0x180167729 | FUN_180163280 | 48 89 **85** | `[rbp+0x6b8], rax` | **STACK** — false positive |
| 0x180167971 | FUN_180163280 | 48 89 **85** | `[rbp+0x6f8], rax` | **STACK** — false positive |
| **0x1802fe926** | **FUN_1802fe820** | 48 89 **93** | `[rbx+0x6a8], rdx` | **CANDIDATE** cb[0x6A8] real install |
| **0x1802fe90b** | **FUN_1802fe820** | 48 89 **93** | `[rbx+0x6b8], rdx` | **CANDIDATE** cb[0x6B8] real install |
| **0x18034bf7c** | **FUN_18034bb50** | 48 89 **bb** | `[rbx+0x6a8], rdi` | **CANDIDATE** cb[0x6A8] real install |
| **0x18034bd04** | **FUN_18034bb50** | 48 89 **83** | `[rbx+0x6b8], rax` | **CANDIDATE** cb[0x6B8] real install |
| **0x180121ff8** | **FUN_180121e30** | 48 89 **b7** | `[rdi+0x6f8], rsi` | **CANDIDATE** cb[0x6F8] real install |
| **0x1803423d0** | **FUN_180342380** | 48 89 **87** | `[rdi+0x6f8], rax` | **CANDIDATE** cb[0x6F8] real install |
| **0x18034474e** | **FUN_180344710** | 48 89 **83** | `[rbx+0x6f8], rax` | **CANDIDATE** cb[0x6F8] real install |

**Clean reclassification**:

- **15 of 22 sites are stack writes** (ModR/M `85` → `[rbp+disp32]`): FUN_1800019a0, FUN_1800700b0, FUN_180077b10, FUN_180106310, FUN_180163280 are each **large obfuscated init functions** with many `local_6a8`-family stack buffers, not cb installers. The displacement collision with Luau's cb offsets is coincidental.
- **7 sites are real pointer-indirect writes** through `rbx` or `rdi` (ModR/M `83/87/93/b7/bb`): these are the **actual cb-slot installer candidates**, distributed across 5 distinct procedures.

### §A.5. Potassium's real cb-slot installer geography (post-correction)

| Procedure | Slots written | Register base | Role (inferred) |
|---|---|---|---|
| **FUN_1802fe820** | 0x6A8 + 0x6B8 | rbx | 2-slot installer: interrupt + userthread (no preresume) |
| **FUN_18034bb50** | 0x6A8 + 0x6B8 | rbx | 2-slot installer: interrupt + userthread (no preresume) |
| **FUN_180121e30** | 0x6F8 | rdi | 1-slot installer: preresume only |
| **FUN_180342380** | 0x6F8 | rdi | 1-slot installer: preresume only |
| **FUN_180344710** | 0x6F8 | rbx | 1-slot installer: preresume only |

**Revised Potassium cb-install posture**: **2 interrupt+userthread paths + 3 preresume paths = 5 single-/dual-slot installers**, NOT the previously-claimed "5-way triple-slot shotgun". This is still a multi-path survival design (≥2 independent install sites per slot), but the redundancy factor is lower than claimed:
- cb[0x6A8] (interrupt): 2× redundant
- cb[0x6B8] (userthread): 2× redundant
- cb[0x6F8] (preresume): 3× redundant

Note: FUN_18034bb50 contains **multiple cb[0x6B8] stores** in different branches (previously listed: 0x18034bd04, 0x18034bf75, 0x18034c1fe, 0x18034c2df, 0x18034c3c0, 0x18034c47e). Only the first was byte-verified here; the rest likely follow the same `rbx`-indirect pattern (FUN_18034bb50 is a dispatcher with per-case installs). Full byte-verification of the remaining FUN_18034bb50 sites and FUN_18034c850, FUN_18034c900 is the next sub-task.

### §A.6. iter501 implication (byte-sequence to copy)

The sentinel qword `0x0CFE8E52CF3DA54B` loaded into rax before every stack write in FUN_1800019a0 is a **candidate value for the stack-write obfuscation pattern** we are NOT copying. We do not want FUN_1800019a0's stack-init code.

For iter501's cb-slot install, the byte sequence to replicate is the **real installer** pattern (e.g. from FUN_180342380 at 0x1803423d0):
```
48 89 87 f8 06 00 00     ; mov [rdi + 0x6f8], rax   ; cb.preresume = <rax>
```
where `rdi` points at the host's `global_State` struct and `rax` holds the preresume trampoline address. This is a single 7-byte store — our iter460 already does the moral equivalent. The upgrade for iter501 is not a byte copy; it is **adding a second installer path** (FUN_180121e30-flavor via rdi in a different code route) so a single Hyperion neutralization step cannot kill the install.

**Section A confidence**: byte decode is HIGH (direct file read). Attribution of the 7 candidate sites to FUN_names is MEDIUM (inherited from REA before wedging; not re-verified against function-boundary analysis this pass). Each candidate site should be cross-checked via its procedure_pseudo_code once REA is unwedged; the real installer must also show `rdi`/`rbx` arriving from a lookup of the host `global_State` (e.g., via a `cb` field of ScriptContext at 0x6A0 base — the per-build Luau offset).

---

## §B. tdb section at 0xff00000000 — CORRECTION

### §B.1. The prior claim

Prior RE (`RE/2026-11-24-potassium-primitive-walk.md` §2 and §6) reported that Potassium.dll carries a **stealth section named "tdb" at VA `0xff00000000`**, size **6224 B**, "shared with Volcano". This claim fed an inference that Potassium's survival primitive depends on tdb contents.

### §B.2. Direct binary check

PE section table enumeration via pefile on the shipped Potassium.dll:

| Section | VA start | VA end | VSize | RSize | Characteristics |
|---|---|---|---|---|---|
| .text | 0x180001000 | 0x1803eac41 | 0x3e9c41 | 0x3e9e00 | RX |
| .rdata | 0x1803eb000 | 0x1804dd748 | 0xf2748 | 0xf2800 | R |
| .data | 0x1804de000 | 0x1804f90e8 | 0x1b0e8 | 0xba00 | RW |
| .pdata | 0x1804fa000 | 0x18051aa84 | 0x20a84 | 0x20c00 | R |
| .rsrc | 0x18051b000 | 0x18051b0f8 | 0xf8 | 0x200 | R |
| .reloc | 0x18051c000 | 0x180522338 | 0x6338 | 0x6400 | R |

**No file-resident section at or near `0xff00000000` exists in Potassium.dll.**

### §B.3. Where the false claim came from

Confirmed REA session cross-pollution: this sweep's own early `list_segments` call (before explicit `document=` disambiguation) returned the section layout of **Real.exe** rather than Potassium.dll, including Real.exe's actual tdb section:

```
(Real.exe) tdb  start=0xff00000000  end=0xff00001850  R W
```

That segment list is a real Real.exe artifact (file-resident), not a Potassium one. The prior RE pass's `read_bytes 0xff00000000` on "Potassium" was answered from the Real.exe-or-Volcano-adjacent cached evidence (the returned subject digest was for VolcanoCore.dll). The 6224-byte "tdb" and the cross-exec sharing claim are both **artifacts of REA cross-session leakage**, not properties of Potassium.

### §B.4. What this means for Potassium's stealth model

Potassium's concealment surface, by direct byte verification, is:
- **No file-resident stealth section at non-standard VA.** The six PE sections above are standard MSVC output.
- **Malformed IAT tarpit** (817 null descriptors, 1635 pefile issues, imphash INVALID) — real, unchanged from prior RE.
- **Near-total string strip** (74 Ghidra-defined strings; `print`/`hookfunction`/`loadstring`/`newcclosure`/`getgenv`/`Luau` = 0 matches) — real, unchanged.
- **Stamped/corrupt TLS directory** (new finding this pass): the TLS data directory at RVA 0x48eb00 size 0x28 points at:
  ```
  StartAddressOfRawData = 0xc4c4c4c5448d3bbc
  EndAddressOfRawData   = 0xc4c4c4c5448d3b6c
  AddressOfIndex        = 0xc4c4c4c5448a1e90
  AddressOfCallBacks    = 0xc4c4c4c544fbf0dc
  ```
  The high dword `0xC4C4C4C5` on every field is the **same 0xC4 stamp** used throughout the IAT tarpit (`original_first_thunk_rva ≈ 0xC4842E0E`, `time_date_stamp = 0xC4C0C004`). The low dwords look like real-but-nonsense RVAs. This is either **deliberate TLS-callback neutralization at ship time** (Potassium does not use TLS callbacks for init — the init runs through CRT `_initterm` from DllMain stub at 0x1803d7190 → user DllMain at 0x1803d7050) OR an artifact of whatever post-processing stamped the IAT tarpit with 0xC4 bleeding into the TLS dir.
  
  Prior RE (`RE/deobf-potassium-tls-callback-2026-11-14.md`) claimed a TLS callback at `.text:0x3f3418`. That claim needs re-verification: the TLS directory as stored in the shipped file does not resolve to any `.text` address, so either the stored directory is stamped and the active loader finds TLS callbacks via another mechanism (patched after load?), OR the earlier claim conflated an export with a TLS callback.

**Revised B-section finding**: Potassium's stealth posture is **entirely data-side** (null-IAT tarpit + stamped TLS + string strip + FNV1a + unsigned) with zero code-side virtualization and **zero file-resident stealth sections**. The 0xff00000000 "tdb" region, if it exists at Potassium runtime, must be **runtime-allocated** (VirtualAlloc with explicit `lpAddress`, or similar) — not shipped in the file.

### §B.5. Does this change the iter500-iter505 roadmap?

Mostly no. The §8 adoption roadmap in the prior primitive-walk file was correctly ordered. The change:
- **P4 (iter503) namespace sed `Luau::` → `Corvus::`**: still correct, still justified by the zero-`Luau`-string finding (which was already independently verified by `search_strings`).
- **P5 (iter504) PE forensic uplift**: still correct — malform IAT, strip exports, unsigned. The "add stealth section at non-standard VA" sub-bullet drops, because Potassium does not do that at file level.
- **P6 (iter505) FNV1a resolver with per-site basis**: unchanged; §C confirms the mechanism.

**Section B confidence**: HIGH (direct PE section table parse + raw TLS directory byte read).

---

## §C. FNV1a vocabulary decode — CARRIED FORWARD FROM PRIOR DOC

The 46-site per-site-basis FNV1a resolver is already **fully resolved** in `RE/fnv1a-potassium-api-reverse-2026-11-14.md` (46/46 sites matched; parent audit `rea-potassium-imports-verify-2026-11-14.md`). All resolver matches hold against the shipped binary at SHA `e3a333838d...` (same build).

Summary (verbatim extract from the resolved table):

**46 resolved resolver sites, by category:**

| Category | Count | APIs |
|---|---:|---|
| Console I/O | 12 | AllocConsole, SetConsoleTitleA ×2, GetStdHandle ×2, GetConsoleMode, SetConsoleMode, GetConsoleWindow, FreeConsole, GetConsoleScreenBufferInfo, FillConsoleOutputCharacterA, FillConsoleOutputAttribute, SetConsoleCursorPosition |
| Clipboard | 8 | OpenClipboard ×2, EmptyClipboard ×2, SetClipboardData ×2, CloseClipboard ×2 |
| Global memory (clipboard payload) | 8 | GlobalAlloc ×2, GlobalLock ×2, GlobalUnlock ×2, GlobalFree ×2 |
| CRT | 5 | strlen ×2, memcpy, wcscpy, rand |
| Registry | 3 | RegOpenKeyExA, RegQueryValueExA, RegCloseKey |
| Loader bootstrap | 3 | GetModuleHandleA ×2, GetProcAddress |
| String conversion | 2 | MultiByteToWideChar ×2 |
| UI dialog | 2 | MessageBoxA, ShowWindow |
| Process | 1 | ExitProcess |
| Crypto | 1 | BCryptGenRandom |

**Resolver pattern** (x86-64, per site):
```
41 B9 ii ii ii ii           mov  r9d, <per-site basis>
41 0F B6 10                 movzx edx, byte [r8]
4D 8D 40 01                 lea   r8, [r8+1]
84 D2                       test  dl, dl
74 ??                       jz    check_hash
0F BE CA                    movsx ecx, dl
41 33 C9                    xor   r9d, ecx
44 69 C9 93 01 00 01        imul  r9d, r9d, 0x01000193
<back to load>
check_hash:
41 81 F9 tt tt tt tt        cmp   r9d, <target hash>
74 ??                       je    resolved
```

Key property carried forward: **each of the 46 call sites uses its own random 32-bit basis**, not the canonical FNV1a seed `0x811C9DC5`. This defeats naive FNV1a dictionary attack unless both the per-site basis and the target hash are extracted from the binary first.

**Prior doc's recommendation stands**: do **not** adopt hash-based IAT in CorvusExec runtime.cpp (ROI low vs direct syscalls). **Do** consider per-site-randomized basis stubs for future armor adds as a cheap static-analysis friction layer. See §9 of `RE/fnv1a-potassium-api-reverse-2026-11-14.md` for the full reasoning.

### §C.1. Behavioural reading of the vocabulary

The resolver's 46-API surface is **entirely user-visible UI + licensing + clipboard**:
- Console setup (Alloc/SetTitle/StdHandle/Mode/BufferInfo/CursorPos) → Potassium shows a styled console window on launch.
- Clipboard full cycle ×2 (CF_TEXT + CF_UNICODETEXT) → copies both plain and formatted output.
- Registry read-only → HKCU license key lookup.
- MessageBoxA + ShowWindow + ExitProcess → "License invalid" dialog + clean exit.
- GetModuleHandleA + GetProcAddress at end → second-pass late-resolver.

**NOT on this surface**: VirtualProtect, NtProtectVirtualMemory, NtRaiseHardError, NtTerminateProcess, CFG SetProcessValidCallTargets, WinHTTP, Winsock, any `lua_*`/`luau_*` host symbol. Potassium's armor (if any) and its Luau integration lives in the **XOR-decoded IAT** that this scan cannot see without a live post-TLS memory dump. The FNV1a resolver covers only the UI/licensing UX, not survival armor.

**Section C confidence**: HIGH (46/46 sites brute-forced to exact-case plain ANSI names across 330+ candidate dictionary, prior doc).

### §C.2. iter505 FNV1a adoption delta (unchanged)

If and when CorvusExec needs to hide additional late-arriving APIs (new UNC closures, new overlay bridges), apply the Potassium per-site-basis pattern **only** to those — not to runtime armor. One `mov r9d, <random_basis>` per resolver site prevents cross-site hash dictionary lift. Keep the armor APIs (NtProtectVirtualMemory et al.) as direct syscalls per W146 Probe_HyperionSyscallDirect, which bypass IAT entirely.

---

## §D. Headline findings (bullet digest for the parent agent)

1. **The "5-way multi-slot cb installer" claim from `RE/2026-11-24-potassium-primitive-walk.md` is WRONG** for 15 of its 22 cited sites. Direct ModR/M byte decode shows those 15 are `mov [rbp+0x6??], rax` (stack-frame writes inside obfuscated init functions), not `mov [cb+0x6??], rax`. The displacement collision with Luau's cb offsets is coincidental.

2. **Potassium's real cb-slot installer geography is thinner**: 2 interrupt+userthread paths (FUN_1802fe820, FUN_18034bb50) via `rbx` + 3 preresume paths (FUN_180121e30, FUN_180342380, FUN_180344710) via `rdi`/`rbx`. Redundancy is 2×/2×/3×, not 5×/5×/5×. Still a multi-path design worth copying for iter501 (one additional path per slot beats zero additional paths), but the previously-claimed 1/15 CorvusExec-vs-Potassium ratio is actually closer to 1/2 or 1/3.

3. **There is NO stealth section `tdb` at `0xff00000000` in Potassium.dll**. That section exists in Real.exe (a sibling święta-czwórka binary), which leaked into prior RE through REA session cross-pollution. Potassium's concealment is **entirely data-side** (malformed IAT + stamped TLS + string strip + FNV1a + unsigned manual-map), with no file-resident stealth section.

4. **Potassium's TLS data directory is 0xC4-stamped** (same marker as the IAT tarpit): `AddressOfCallBacks = 0xc4c4c4c544fbf0dc` etc. The `RE/deobf-potassium-tls-callback-2026-11-14.md` claim of a "TLS callback at `.text:0x3f3418`" needs re-verification — the shipped TLS directory does not point to any `.text` address. Init runs through the CRT stub at EP `0x1803d7190` → user DllMain at `0x1803d7050`, not via a TLS callback.

5. **FNV1a vocabulary (§C) is intact and unchanged**: 46/46 resolver sites remain mapped to UI/licensing/clipboard APIs, no armor on the hash surface. Per-site-basis is the trick worth copying for CorvusExec iter505 (cheap static-analysis friction), not hash-based IAT (ROI negative vs direct syscalls).

## §E. Open sub-tasks for next sweep (REA required)

- **E1**: Decompile FUN_1802fe820, FUN_18034bb50, FUN_180121e30, FUN_180342380, FUN_180344710 to confirm each really installs on the host's `global_State` (callers resolve `rbx`/`rdi` from a ScriptContext field at the Luau cb base).
- **E2**: Byte-verify the remaining 10 FUN_18034bb50-area sites (0x18034bf75, 0x18034c1fe, 0x18034c2df, 0x18034c3c0, 0x18034c47e, 0x18034c8d5, 0x18034cb1e) to confirm they all use `rbx`/`rdi` indirection.
- **E3**: Static disassembly of 0x1803d7050 (user DllMain proper) — enumerate what runs at DLL_PROCESS_ATTACH.
- **E4**: Verify the `RE/deobf-potassium-tls-callback-2026-11-14.md` claim against stamped TLS directory — is there a runtime patcher that fixes up the TLS dir after load, or is the earlier claim wrong?
- **E5**: Live post-TLS IAT dump of Potassium.dll in a safe environment, to see what armor (if any) lives in the 510-slot XOR-decoded IAT behind the plaintext FNV1a resolver.

---

**End of §A/§B/§C deep sweep. REA cleanup prerequisite: user-side MCP restart + Defender exception on `C:\Users\dasti\AppData\Local\Temp\rea-ghidra-*`.**
