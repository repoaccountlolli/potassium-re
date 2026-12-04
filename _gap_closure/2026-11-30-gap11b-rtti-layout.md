---
date: 2026-11-30
scope: gap-11b — Potassium.dll RTTI storage layout; COL -> vftable -> _Do_call walk; 12-bridge mapping
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll (10,548,736 B)
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233 (re-hashed this session, matches)
tools: pefile 2024.8.26, capstone 5.0.7, python -I. No REA. All reads are file-offset / VA reads from the on-disk image.
scripts: C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\gap11b\ (lib.py, s1.py .. s12.py)
status: RESOLVED for the layout and the COL/vftable walk. _Do_call located for 8/8 Potassium UNC wrappers. Lambda body resolved as a call/jmp target for 5/8; inlined into _Do_call for 3/8 (not separately resolved). Bridge mapping: 8 real bridges; the other 4 table rows are a namespace token, a data-class namespace, and an ix:: library lambda.
---

# gap-11b — RTTI storage layout and COL -> vftable -> _Do_call walk

## 0. Verdict (read first)

1. **The layout IS standard MSVC x64. Gap 11's "TD-at-name-0x10 is WRONG" was a bad anchor, not a bad layout.** Gap 11 took the *mid-name* byte (the decoded `rconsoleinput` / `messagebox` substring) as the name start. The real name starts at the plain `.?AV` prefix. `TD = name_start - 0x10` holds for **463/463** TypeDescriptors (vfptr `0x180435B78`, spare `0`). See §2.
2. **The Caesar decode is mod-26, not byte-5.** The two "decode anomalies" (`messagebo^`, `=ebSocket`) are naive-byte-5 artifacts. mod-26 gives `messagebox` and `WebSocket`. See §5.
3. **The COL is XOR-0xC4 over all 24 bytes, and decodes to a standard COL.** `sig=1, offset=0, cdOffset=0, pTypeDescriptor==TD rva, pSelf==COL rva`. 8/8 wrappers checked. See §3.
4. **The vftable is XOR-0xC4 over every qword.** `vft[-1]` is the absolute COL VA. `vft[0..5]` are six `.text` slots. See §4.
5. **Premise correction: `_Do_call` is slot 2, not slot 1.** Slot 0 is copy-construct, slot 1 is move-construct, and slot 2 is the only slot that reads the third argument (`int*`) and calls lambda code. See §4.2.
6. **Premise correction: the 12 "bridges" are 8 Potassium UNC bridges plus 4 non-bridge tokens.** `MiscFuncs` is a namespace inside `HttpGet`. `Drawing`/`DrawingAPI` are data classes. `WebSocket` is an `ix::` library lambda. See §6.
7. **None of the 5 resolved lambda-body candidates is in the F34 TSV (0 of 54 rows match).** The byte-cited reason is that F34's epilogue filter (explicit `mov eax,N`) does not select these bodies (§6.1). Whether F34 is otherwise complete is open.

Open items at the end of the report (§8).

---

## 1. Hypothesized RTTI record layout (annotated C, byte-verified)

```c
// ---- TypeDescriptor (.data, PLAIN on disk). 463 instances. ----
struct TypeDescriptor {                 // size = 0x10 + strlen(name)+1
    void*    pVFTable;                  // +0x00  0x180435B78 (std::type_info vtable). 463/463 plain.
    void*    _M_data;                   // +0x08  0.                                  463/463.
    char     name[];                    // +0x10  ".?AV" / ".?AU" / ".?AW" / ".?AT" / ".?AE" PLAIN prefix,
                                        //         then body Caesar-shifted (see §5), NUL-terminated.
};

// ---- RTTICompleteObjectLocator (24 B, ENTIRE struct XOR-0xC4 on disk). ----
struct RTTICompleteObjectLocator {      // decoded values shown
    uint32 signature;                   // +0x00  1          (disk C5 C4 C4 C4)
    uint32 offset;                      // +0x04  0
    uint32 cdOffset;                    // +0x08  0
    int32  pTypeDescriptor;             // +0x0C  RVA of TD   (== TD_VA - 0x180000000)
    int32  pClassHierarchyDescriptor;   // +0x10  RVA of CHD  (not walked; e.g. 0x49A250)
    int32  pSelf;                       // +0x14  RVA of COL  (== COL_VA - 0x180000000)
};

// ---- vftable (.rdata, every qword XOR-0xC4 on disk). ----
struct VFTable {
    uint64 colPtr;                      // vft[-1]  absolute COL VA (0x18049A2A8 for rconsoleinput wrapper)
    void*  slot[6];                     // vft[0..5] all decode to .text VAs (count = 6 for all 8 wrappers)
};
```

Notes on what is *not* XOR-encoded: the TypeDescriptor (plain, §2). The 16 bytes before a name are **not** XOR-encoded either: the TD header is plain. Attempting an XOR-C4 decode of the 16 bytes before a mid-name anchor gives garbage (§2.3 control).

---

## 2. TypeDescriptor layout — byte evidence

### 2.1 Structural scan

Prefix scan `\.\?A[VUWTE]` over `.data` + `.rdata` found **463 TypeDescriptor name starts**, all in `.data`. The count matches the master index (463 TDs, F160/F191). For each, the TD is taken to be `name_start - 0x10`.

| check | result |
|---|---|
| TD+0x00 qword == `0x180435B78` | 463 / 463 |
| TD+0x08 qword == `0` | 463 / 463 |

Byte evidence (plain, from the file):
- `rconsoleinput` wrapper TD `0x1804E5F10`, raw bytes TD+0..16: `78 5b 43 80 01 00 00 00 | 00 00 00 00 00 00 00 00` = `(0x180435B78, 0)`.
- Primary lambda-class TD `0x1804E0C50` (`.?AV<lambda_4>@?1???R<lambda_1>@?1??rconsoleinput@@YAHPEAUlua_State@@@Z@QEBA@XZ@`): raw `78 5b 43 80 01 00 00 00 00 00 00 00 00 00 00 00` = `(0x180435B78, 0)`.

### 2.2 Why gap 11 saw "text before the name"

Gap 11 anchored on the **mid-name** encoded offset (`0x1804E0C84` is inside the TD name of `0x1804E0C50`, at name offset `0x34`). `0x1804E0C84 - 0x10 = 0x1804E0C74` is name bytes, not a TD. Decoded, those bytes read as text, which is what gap 11 observed. The same applies to every bridge name VA in the gap-11 table.

| anchor (gap 11 VA) | in TD record | offset in name | `-0x10` 8-byte qwords (plain) | XOR-C4 decode |
|---|---|---|---|---|
| `0x1804E0C84` (rconsoleinput) | `0x1804E0C50` | +0x34 | `0x6669677266713C57`, `0x3F3F363F403E365F` (text) | `0xA2ADA3B6A2B5F893`, `0xFBFBF2FB84FAF29B` (garbage) |
| `0x1804E0E55` (HttpGet) | TD not located as a standalone record | mid | `0x5F6669677266713C`, `0x3F3F363F403E3636` (text) | (garbage) |
| `0x1804E0CF4` (decompile) | TD not located as a standalone record | mid | `0x6669677266713C57`, `0x3F3F363F403E375F` (text) | (garbage) |

Conclusion: the anchor was wrong. The layout is fine.

### 2.3 Caesar + prefix semantics (confirmed)

- Raw `.?AV` at name start is plain. The body after the 4-byte prefix is letter-shifted: letters mod 26 (`+5`), digits mod 10 (`+5`), everything else verbatim (`@ ? $ < > ,`).
- Decode used: `dec(b) = (b - 5) mod 26` within the letter's case; `dec(d) = (d - 5) mod 10` for digits.
- Verified on the encoded `rconsoleinput` run at file offset `0x4DF684` (VA `0x1804E0C84`): raw `77 68 74 73 78 74 71 6A 6E 73 75 7A 79` = `whtsxtqjnsuzy` = `enc("rconsoleinput")` under mod-26. Second copy at file `0x4E495B` (VA `0x1804E5F5B`) = the secondary `_Func_impl` tail.

---

## 3. COL walk (XOR-0xC4 over the whole 24 bytes)

Method: search the file for the TD RVA as 4 little-endian bytes each XOR-0xC4; take `p - 12` as candidate COL; accept if decoded `sig==1` at COL+0 and decoded `pSelf == COL RVA` at COL+20.

| result | count |
|---|---|
| TDs with >=1 valid COL | 277 / 463 |
| total TD->COL pairs | 358 |
| TDs with no COL (non-polymorphic lambda classes, plain data classes, etc.) | 186 |

The 186 no-COL TDs include the primary lambda-class TDs (`0x1804E0C50` rconsoleinput-lambda, `0x1804E0DC0` request-lambda). Those classes are non-polymorphic, so the compiler emits no COL for them. Their TD is still referenced by code (`typeid`/`std::function` target type), not by a COL.

### 3.1 Decoded COL for the 8 wrappers (byte-cited)

| wrapper TD | COL VA | raw COL bytes (24 B) | decoded sig | off | cdOff | pTD | pCHD | pSelf |
|---|---|---|---|---|---|---|---|---|
| `0x1804E5F10` rconsoleinput | `0x18049A2A8` | `C5 C4 C4 C4 C4 C4 C4 C4 C4 C4 C4 C4 D4 9B 8A C4 94 66 8D C4 6C 66 8D C4` | 1 | 0 | 0 | `0x4E5F10` (==TD) | `0x49A250` | `0x49A2A8` (==COL) |
| `0x1804E8CA0` decompile | `0x18049E6E8` | (XOR) | 1 | 0 | 0 | `0x4E8CA0` | `0x49E710` | `0x49E6E8` |
| `0x1804E91A0` request | `0x18049F148` | (XOR) | 1 | 0 | 0 | `0x4E91A0` | `0x49F258` | `0x49F148` |
| `0x1804E9230` HttpGet | `0x18049F270` | (XOR) | 1 | 0 | 0 | `0x4E9230` | `0x49F2E0` | `0x49F270` |
| `0x1804E92C0` messagebox | `0x18049F2F8` | (XOR) | 1 | 0 | 0 | `0x4E92C0` | `0x49F188` | `0x49F2F8` |
| `0x1804E96E0` SetGameMenuOpen | `0x18049F5D8` | (XOR) | 1 | 0 | 0 | `0x4E96E0` | `0x49F618` | `0x49F5D8` |
| `0x1804E9740` ForceDefaultCursor | `0x18049F5B0` | (XOR) | 1 | 0 | 0 | `0x4E9740` | `0x49F600` | `0x49F5B0` |
| `0x1804E97B0` OnTeleport | `0x18049F6C8` | (XOR) | 1 | 0 | 0 | `0x4E97B0` | `0x49F718` | `0x49F6C8` |

8/8: `pTD == TD rva` and `pSelf == COL rva`. The decoded values in the table are the `s10.py` output for each wrapper, byte-for-byte. The rconsoleinput row is the worked example: `sig=1, off=0, cdOff=0, pTD=0x4E5F10, pCHD=0x49A250, pSelf=0x49A2A8`.

---

## 4. vftable and slots

### 4.1 COL -> vftable

Search for the COL VA as an absolute 64-bit qword, XOR-0xC4 per byte, at `vft-8`. The RVA-form search also hits, but it is a false positive: it matches COL+20 (`pSelf` followed by four zero bytes), which overlaps the COL. Excluding self-overlap leaves one candidate per COL.

| result | count |
|---|---|
| COL refs with exactly one valid vftable | 319 / 358 |
| COL refs with >1 valid vftable | 0 |
| COL refs with no valid vftable | 39 (open, see §8) |

Worked example, rconsoleinput wrapper: `vft[-1]` raw bytes at `0x1804877A8` = `6C 66 8D 44 C5 C4 C4 C4`. XOR-0xC4 -> `A8 A2 49 80 01 00 00 00` = `0x000000018049A2A8` = COL VA. `vft = 0x1804877B0`.

### 4.2 Slot assignment (byte-evidence per slot)

Decoded vftable slots (rconsoleinput wrapper, `vft = 0x1804877B0`):

| slot | VA | disasm evidence | role |
|---|---|---|---|
| 0 | `0x18023D8A0` | `push rbx; mov rbx,rdx; lea rax,[vtbl]; mov [rdx],rax; lea rdx,[rcx+8]; lea rcx,[rbx+8]; call 0x180094950` | `_Copy`-style: builds new object at `rdx` from `this` |
| 1 | `0x18023D860` | `lea rax,[vtbl]; mov [rdx],rax; zero fields; ...` writes `rdx` and clears `[rcx+8]/[rcx+0x18]` | `_Move`-style: move-constructs into `rdx` and clears source |
| 2 | `0x18023D800` | `mov rdi,[r8]` (3rd arg `int*`); calls `0x180192D20` (lambda body, L-cap prologue) | **`_Do_call`** |
| 3 | `0x18023D7F0` | `lea rax,[type_info]; ret` | `_Target_type` |
| 4 | `0x18023D7B0` | `movzx ebx,dl; add rcx,8; call 0x180094DB0` | `_Target(bool)`-style |
| 5 | `0x180118650` | `lea rax,[rcx+8]; ret` | `_Get` (returns functor pointer). Shared by all 8. |

Premise check: the brief said slot 1 is `_Do_call`. Byte evidence says **slot 1 is move-construct** (writes into `rdx`, clears the source, returns `rdx`). The real `_Do_call` is **slot 2**.

Slot-2 is `_Do_call` for the 5 lua-signature wrappers, by the `[r8]` read: `rconsoleinput` (`mov rdi,[r8]`), `decompile` (`[r8]` store), `request` (`r8, [r8]`), `HttpGet` (`rbx,[r8]`), `messagebox` (`rbx,[r8]`). For the 3 `void(...)` wrappers (SetGameMenuOpen, ForceDefaultCursor, OnTeleport) there is no `int*` argument, so no `[r8]` read is expected. Their slot 2 is assigned by the same slot order (slots 0/1/3/5 match the lua-wrappers' shapes, slot 0 and 1 are copy/move in all 8). That is a vtable-order inference, not a direct byte read of the argument.

Slots 0 and 1 are identical for messagebox, SetGameMenuOpen, ForceDefaultCursor, OnTeleport (`0x180286230`, `0x1802C4E10`, `0x1802C5020`, `0x1802C9900` respectively). This is the trivially-copyable-functor case: the copy and move bodies fold to the same bytes (ICF).

---

## 5. Caesar decode and the two anomalies

Decoder rule (verified against 463 names, and against the 0-byte NUL terminator):
- letters: `((b - base - 5) mod 26) + base`, `base` = `a` or `A`.
- digits: `((b - '0' - 5) mod 10) + '0'`.
- all other bytes verbatim. The `.?A[VUWTE]` prefix is plain and not decoded.

Naive byte-5 decode (what gap 11 and the brief's step 2 used) is **wrong**. It mis-decodes wrap-around letters.

| anomaly (gap 11) | raw bytes | naive byte-5 | mod-26 (correct) |
|---|---|---|---|
| `messagebo^` @ `0x1804E0EBA` | `72 6A 78 78 66 6C 6A 67 74 63 40 40 44 ...` | `messagebo^;;?AHP` | `messagebox@@YAHP` |
| `=ebSocket` @ `0x1804E06B7` | `42 6A 67 58 74 68 70 6A 79 40 6E 63 40 40 56 4A` | `=ebSocket;i^;;QE` | `WebSocket@ix@@QE` |

Explanation: the encoder shifts `x` by +5 mod 26 to `c` (raw `63`), and `W` to `B` (raw `42`). A naive `-5` byte decode gives `^` (`0x5E`) and `=` (`0x3D`). The true letters are recovered by the wrap-around. So neither anomaly is a per-site key change and neither is a boundary artifact. The rule is simply mod-26.

Also noted: the `@` chars that gap 11 rendered as `;` in the naive decode are plain `@` (`0x40`) in the raw bytes. The naive decode mangled them too.

---

## 6. 12-bridge mapping

Column legend. `wrapper TD` is the COL-bearing `_Func_impl_no_alloc` record, the RTTI record that holds the walk. `_Do_call` is vft[2]. `body` is the best byte-cited call/jmp target from `_Do_call`. `in-F34` means the body VA is one of the 54 rows in `luau/_sources/2026-11-29-F34-candidates.tsv` (checked by set membership, F34 = 54 rows).

| # | name (gap 11) | kind | wrapper TD (RTTI record) | COL | vftable | `_Do_call` | lambda body | in-F34 |
|---|---|---|---|---|---|---|---|---|
| 1 | rconsoleinput | Potassium UNC bridge | `0x1804E5F10` | `0x18049A2A8` | `0x1804877B0` | `0x18023D800` (slot 2) | `0x180192D20` (`call` from slot 2; prologue `40 53 48 83 EC 50 48 8B`; epilogue `add rsp,0x50; pop rbx; ret`) | no |
| 2 | decompile | Potassium UNC bridge | `0x1804E8CA0` | `0x18049E6E8` | `0x180488D08` | `0x180252540` (slot 2) | `0x1802525D0` (`jmp` tail from slot 2; prologue `40 55 53 57 48 8D 6C 24`) | no |
| 3 | request | Potassium UNC bridge | `0x1804E91A0` | `0x18049F148` | `0x1804890B8` | `0x180286020` (slot 2) | `0x180283800` (`jmp` tail from slot 2; prologue `40 55 53 56 57 41 54 41`) | no |
| 4 | HttpGet | Potassium UNC bridge | `0x1804E9230` | `0x18049F270` | `0x180489158` | `0x180286120` (slot 2) | **UNRESOLVED**. slot 2 `jmp` is intra-function (`0x180286153`, tail `add rsp,0x20; pop rbx; ret`); the `call 0x180192FC0` target is not lambda-shaped (`pop rsi; pop rbp; ret`). Treat body as inlined into `_Do_call`. | no (no body VA to test) |
| 5 | MiscFuncs | namespace token | (inside `HttpGet@MiscFuncs` name, wrapper `0x1804E9230`) | — | — | — | n/a. Not a separate TD or wrapper. | n/a |
| 6 | messagebox | Potassium UNC bridge | `0x1804E92C0` | `0x18049F2F8` | `0x180489108` | `0x180286200` (slot 2) | `0x180192DF0` (`call` from slot 2; prologue `40 53 48 83 EC 60 0F 29`; epilogue `add rsp,0x60; pop rbx; ret`). Prologue is L-cap-like but lacks `mov rbx,rcx`. | no |
| 7 | WebSocket | ix:: library lambda, NOT Potassium-authored | wrapper `0x1804E26C0` (`_Func_impl<lambda_1 of ix::WebSocket::run>`, COL `0x180492318`); primary `0x1804E0690` (no COL) | `0x180492318` | not walked | not walked | n/a (library code) | n/a |
| 8 | ForceDefaultCursor | Potassium UNC bridge (void) | `0x1804E9740` | `0x18049F5B0` | `0x180489BE8` | `0x1802C4E40` (slot 2, 465-B extent) | **UNRESOLVED**. slot 2 is large and inlines the body; `call` targets are IAT thunk (`ff 25`), a 0x1802BFD90 helper, and `0x1803D6420`. No single lambda-shaped callee. | no |
| 9 | SetGameMenuOpen | Potassium UNC bridge (void) | `0x1804E96E0` | `0x18049F5D8` | `0x180489BB0` | `0x1802C4C80` (slot 2, 400-B extent) | **UNRESOLVED**. Same pattern as #8 (inlined). | no |
| 10 | OnTeleport | Potassium UNC bridge (void, takes `Instance*`) | `0x1804E97B0` | `0x18049F6C8` | `0x18048E040` | `0x1802C98F0` (slot 2) | `0x1802C8650` (`jmp` tail from slot 2; prologue `48 89 5C 24 10 48 89 74`) | no |
| 11 | Drawing | namespace token | shares bytes with `DrawingAPI` (`0x1804E8D95`) | — | — | — | n/a. Namespace prefix of `DrawingAPI` classes. | n/a |
| 12 | DrawingAPI | data classes, NOT bridges | e.g. `QuadType@DrawingAPI` TD `0x1804E8DA8`, COL `0x18049E868` | — | — | — | n/a. No `_Func_impl` TD names `DrawingAPI` (grep over 277 COL-bearing TDs). | n/a |

Summary: **8 Potassium UNC bridges mapped** (rows 1, 2, 3, 4, 6, 8, 9, 10). A lambda body is resolved as a call or jmp target for **5** of them (rows 1, 2, 3, 6, 10). Rows 4, 8, 9 are inlined into `_Do_call` and unresolved. None of the 5 bodies is an F34 row.

### 6.1 Lambda-body target check against F34

The F34 TSV contains 54 rows (`va size nresults has_call head_hex`). None of the 5 resolved body VAs (`0x180192D20`, `0x1802525D0`, `0x180283800`, `0x180192DF0`, `0x1802C8650`) is an F34 row. None of the three `_Do_call` VAs is an F34 row either. No F34 row falls inside any of the 8 slot-2 extents.

Why `0x180192D20` (rconsoleinput body) is not F34: it matches F34's stated prologue regex `40 53 48 83 EC ?? 48 8B D9`, but its epilogue is `add rsp,0x50; pop rbx; ret` with **no** explicit `mov eax, N` before it. F34's filter requires an explicit int-return epilogue, so the body is excluded by the F34 filter, not by F34 being wrong about it. Same reasoning for `0x180192DF0` (epilogue `add rsp,0x60; pop rbx; ret`).

Caveat: F34 was built from prologue shape + explicit-int epilogue. Bodies whose return is a tail call, or whose int return is produced by a helper, are invisible to that filter. The 5 bodies here have that shape. So "not in F34" here means "the F34 filter did not select them", not "they are not lua_CFunction bodies". Open item §8.

### 6.2 Bridge-type evidence

All 8 wrappers have `_Func_impl_no_alloc<...>` names with `<lambda_1 ...>` / `<lambda_N ...>` and a `std` tail, consistent with `std::function<int(lua_State*, int*)>` (rows 1-4, 6) or `std::function<void(...)>` (rows 8-10). The `int(lua_State*)` signature is in the decoded names for rows 1-4 and 6 (`YAHPEAUlua_State@@@Z`). The three void rows carry `X$$V` / `X_N@Z` (bool/void) tails.

---

## 7. Mapping summary (what is actually closed)

- RTTI record layout: **closed** (standard MSVC TD/COL; COL and vftable XOR-0xC4; TD plain).
- COL -> vftable for the 8 bridges: **closed**. Unique vftable each.
- `_Do_call` slot: **closed** for the 8 bridges as slot 2 (byte-evidence for 5 via `[r8]`; ordering inference for the 3 void wrappers).
- Lambda body VA: **closed** for rows 1, 2, 3, 6, 10. **Open** for rows 4, 8, 9 (inlined into `_Do_call`).
- In-F34: **0 of 5** resolved bodies are F34 rows; the reason is the F34 epilogue filter (§6.1), not a proof the bodies are not lua_CFunctions.

---

## 8. Open items (not guessed)

1. **Primary lambda-class TDs** for decompile, HttpGet, messagebox, SetGameMenuOpen, ForceDefaultCursor, OnTeleport were not located as standalone `.?AV` records. The primary name bytes (`0x1804E0CF4` etc.) sit inside another record's name range. Gap 11's primary VAs are therefore not TD starts. Only the wrapper TDs and two primary TDs (rconsoleinput `0x1804E0C50`, request `0x1804E0DC0`) are confirmed records.
2. **39 COL refs with no valid vftable** (358 - 319). Cause unknown; possibly vftables whose slot 0/1 are not `.text`.
3. **Rows 4, 8, 9 lambda bodies**: inlined into `_Do_call`. A body VA needs either a manual split of the `_Do_call` extent or the REA xref path that the gap-11 fork could not run. Not guessed here.
4. **Void wrappers' `_Do_call`**: slot 2 by ordering inference, not by `[r8]`. A direct byte read of the `bool` argument use would close it.
5. **F34 filter**: F34 excludes bodies with tail-call or helper-produced int returns. A second F34-style pass on tail-jmp targets would test whether the 5 resolved bodies are lua_CFunctions.
6. **`0x1804E26C0` (ix run lambda) and `0x1804E2510` (ix ctor lambda) vftables** not walked; out of Potassium-own scope.

---

## 9. Reproduction (scratchpad, not committed)

- `lib.py`: PE section map, VA<->file offset, Caesar mod-26 `dec`/`enc`, XOR-C4 qword decode.
- `s1.py`: prefix scan -> 463 TDs, TD-layout check, COL search (XOR, sig+pSelf). Writes `tds.pkl`.
- `s2.py`/`s3.py`: COL -> vftable (absolute 64-bit qword, XOR-C4, self-overlap excluded). Writes `valid_map.pkl`.
- `s4.py`..`s9.py`: slot disassembly, `[r8]` argument-use check, call/jmp target enumeration, F34 membership, anomaly decode.
- `s10.py`: byte evidence dump for the 8 wrappers (TD/COL/vft raw bytes + decoded fields).
- `s11.py`: tail-epilogue check for body candidates, TD control experiment.
- `s12.py`: primary-TD lookup.

Note: the scratchpad `common.py` used by other forks was overwritten mid-session. All results here come from `gap11b/lib.py` only.

---

## 10. Relation to the brief's steps

| brief step | outcome |
|---|---|
| 1 iterate `.data` 8-byte-aligned | done via prefix scan (every TD name starts at a plain `.?A*` prefix, so 8-byte alignment is not needed to find names) |
| 2 Caesar+5 byte-5 scan | **wrong decoder**; replaced by mod-26 (§5) |
| 3 record name VA, decoded name, length | 463 TDs recorded (`tds.pkl`) |
| 4 16/24/32 bytes before name | done; before the **TD** (name-0x10) the 16 bytes are plain `(0x180435B78, 0)`; before the mid-name anchor they are text (§2.2) |
| 5 hypothesize record layout | §1 (standard MSVC) |
| 6 cross-reference 3 bridges | rconsoleinput, decompile, request, HttpGet, messagebox, ForceDefaultCursor, SetGameMenuOpen, OnTeleport all walked; §3-4 |
| 7 COL -> vftable -> slot 1 disasm | COL -> vftable done; **slot 1 is move-construct; `_Do_call` is slot 2** (§4.2) |
| 8 compare with F34 | done; 0 of 5 resolved bodies are F34 rows; reason §6.1 |
| "XOR-C4 16 bytes before name decode as 2 valid pointers" | no: XOR-decoded bytes before a mid-name anchor are garbage (§2.2). The TD is plain; the COL/vft are XOR. |
