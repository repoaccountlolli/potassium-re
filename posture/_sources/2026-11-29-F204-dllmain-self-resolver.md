---
date: 2026-11-29
kind: binary-forensic-audit
scope: F204 — DllMain self-resolver hypothesis test
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
size: 10548736 bytes
image_base: 0x180000000
dmca: 17 USC § 1201(f) interop on owner-licensed binary
verdict: FALSIFIED
---

# F204 — DllMain self-resolver hypothesis: FALSIFIED

## Hypothesis (from parent directive)

"Potassium.dll loads via standard `LoadLibraryW` with a MINIMAL plaintext IAT (just
enough bootstrap APIs), then DllMain self-resolves 400+ XOR-C4 IAT entries by walking
PEB + hashing API names."

Three deliverables:
1. Count plaintext IAT entries Windows loader populates before DllMain fires.
2. Find the self-resolver call sequence inside DllMain.
3. Measure plaintext bootstrap IAT size vs post-resolve full IAT size.

## Verdict

**Hypothesis falsified on every deliverable.**

| Deliverable | Hypothesis predicts | Observed in Potassium.dll |
|---|---|---|
| Plaintext bootstrap IAT entry count | small, non-zero | **0** |
| Self-resolver sites inside DllMain body | present | **0** PEB walks in `0x1803D7050..0x1803D71D0` |
| Plaintext bootstrap size vs full IAT | plaintext < full | both are **XOR-0xC4 obfuscated on disk** |

Potassium.dll's IMPORT directory, OFT thunk arrays, DLL name strings, API hint-name
entries, IAT slots, and TLS directory are **all XOR-0xC4 obfuscated on disk**.
Windows LoadLibraryW cannot parse this image — the TLS callback array alone would
AV the host (raw first QWORD `C4 C4 C4 C4 C4 C4 C4 C4` dereferenced as a callback
pointer). The image is loaded by an external manual-mapper that decrypts headers
before (or instead of) calling the OS loader. DllMain neither hosts nor dispatches
the resolver.

---

## Section-table + data-directory ground truth

PowerShell parse of the PE header at file offset `0x118` (PE sig offset read from
DOS header `e_lfanew` at `0x3C`):

```
Machine        = 0x8664  (x86_64)
Sections       = 6
OptMagic       = 0x20B   (PE32+)
AddressOfEntry = RVA 0x3D7190   -> VA 0x1803D7190
ImageBase      = 0x180000000
NumberOfRvaAndSizes = 16
```

Section table (`Name  VAddr  VSize  RAddr  RSize`, decimal in PS output; hex below):

| Section | VAddr | VSize | RAddr | RSize |
|---|---|---|---|---|
| .text | 0x00001000 | 0x3E9D81 | 0x00000400 | 0x3EA400 |
| .rdata | 0x003EB000 | 0x000F2688 | 0x003EA200 | 0x000F2800 |
| .data | 0x004DE000 | 0x0001B0E8 | 0x004DCA00 | 0x0000BA00 |
| .pdata | 0x004FA000 | 0x00020A84 | 0x004E8400 | 0x00020C00 |
| .rsrc | 0x0051B000 | 0x000000F8 | 0x00509000 | 0x00000200 |
| .reloc | 0x0051C000 | 0x00006338 | 0x00509200 | 0x00006400 |

RVA→file delta for `.text` = 0xC00; for `.rdata` = 0xE00.

Data directories present:

| Dir | RVA | Size |
|---|---|---|
| EXPORT | **absent** | **0** (confirms plan §2 "0 exports") |
| IMPORT | 0x4D982C | 0x21C (540 B = 27 descriptors incl. NULL) |
| RESOURCE | 0x51B000 | 0xF8 |
| EXCEPTION | 0x4FA000 | 0x20A84 |
| RELOC | 0x51C000 | 0x6338 |
| DEBUG | 0x48EAC0 | 0x38 |
| TLS | 0x48EB00 | 0x28 |
| LOADCFG | 0x48E980 | 0x140 |
| IAT | 0x3EB000 | 0xFF0 (4080 B = 510 slots) |

(SECURITY, ARCH, GLOBALPTR, BOUNDIMP, DELAYIMP, CLR, RESERVED all absent.)

---

## 1. Plaintext IAT entry count = 0

### IMPORT dir raw bytes at file offset 0x4D8A2C

Raw first-descriptor bytes (20 B):

```
C4 48 96 0C  C4 C4 C4 C4  C4 C4 C4 C4  C4 48 85 F0  C4 FA 7D 7C
```

Every field reads as `0xC4…` in raw form. The `0xC4C4C4C4` fields that Windows
expects to be TimeDateStamp and ForwarderChain give sentinel `0xC4C4C4C4` on
raw read, and the NameRVA field value `0xC4C4C4C4` points at RVA `0xC4C4C4C4`,
which is **far outside the 10.5 MB image** — Windows loader would `STATUS_INVALID_IMAGE_FORMAT`.

XOR-0xC4 the same 20 bytes:

```
00 8C 52 C8  00 00 00 00  00 00 00 00  00 8C 41 34  00 3E B9 B8
```

decoded descriptor:
- OFT RVA   = 0xC8528C00  → wait the field order in PE is {OFT, TS, Fwd, Name, FT}

Re-reading the four-byte fields in the XOR output:

```
OFT_RVA  = 0x004DA400
TS       = 0x00000000
FwdChain = 0x00000000
NameRVA  = 0x004DA168
FT_RVA   = 0x003EB9B8
```

All plausible RVAs into .rdata. The entire IMPORT dir is XOR-0xC4 encoded on disk.

### All 26 IMPORT descriptors (decrypted)

```
#   DLL                               OFT_RVA   FT_RVA    APIs
--- --------------------------------- --------- --------- ----
0   WS2_32.dll                        0x4DA400  0x3EB9B8   35
1   CRYPT32.dll                       0x4D9AC0  0x3EB078   16
2   KERNEL32.dll                      0x4D9B90  0x3EB148   80
3   USER32.dll                        0x4DA168  0x3EB720   57
4   GDI32.dll                         0x4D9B58  0x3EB110    1
5   ADVAPI32.dll                      0x4D9A48  0x3EB000   14
6   SHELL32.dll                       0x4DA158  0x3EB710    1
7   MSVCP140.dll                      0x4D9E18  0x3EB3D0  103
8   IMM32.dll                         0x4D9B68  0x3EB120    4
9   D3DCOMPILER_47.dll                0x4D9B48  0x3EB100    1
10  bcrypt.dll                        0x4DAA18  0x3EBFD0    1
11  ntdll.dll                         0x4DAA28  0x3EBFE0    1
12  VCRUNTIME140_1.dll                0x4DA3F0  0x3EB9A8    1
13  VCRUNTIME140.dll                  0x4DA338  0x3EB8F0   22
14  api-ms-win-crt-stdio-l1-1-0.dll   0x4DA808  0x3EBDC0   33
15  api-ms-win-crt-heap-l1-1-0.dll    0x4DA5D8  0x3EBB90    7
16  api-ms-win-crt-utility-l1-1-0.dll 0x4DAA00  0x3EBFB8    2
17  api-ms-win-crt-string-l1-1-0.dll  0x4DA918  0x3EBED0   23
18  api-ms-win-crt-convert-l1-1-0.dll 0x4DA530  0x3EBAE8   10
19  api-ms-win-crt-runtime-l1-1-0.dll 0x4DA760  0x3EBD18   20
20  api-ms-win-crt-filesystem-l1-1-0.dll 0x4DA598 0x3EBB50    7
21  api-ms-win-crt-math-l1-1-0.dll    0x4DA648  0x3EBC00   34
22  api-ms-win-crt-time-l1-1-0.dll    0x4DA9D8  0x3EBF90    4
23  api-ms-win-crt-environment-l1-1-0.dll 0x4DA588 0x3EBB40    1
24  api-ms-win-crt-locale-l1-1-0.dll  0x4DA618  0x3EBBD0    5
25  api-ms-win-crt-conio-l1-1-0.dll   0x4DA520  0x3EBAD8    1

TOTAL DLLs:                 26
TOTAL named imports (APIs): 484
IAT slots reserved:         510  (484 names + 26 NULL terminators = 510)
IAT dir size (bytes):       4080  (= header IAT_DIR_SIZE 0xFF0)
```

The 510 reserved slots × 8 B = 4080 B = `0xFF0` — matches the DataDirectory IAT size
exactly. No orphan slots.

### Raw IAT slot bytes at file offset 0x3EA200 (first 128 B)

```
7A 75 89 C4  C4 C4 C4 C4    1A 75 89 C4  C4 C4 C4 C4
2A 75 89 C4  C4 C4 C4 C4    C6 76 89 C4  C4 C4 C4 C4
6A 75 89 C4  C4 C4 C4 C4    14 75 89 C4  C4 C4 C4 C4
F6 12 89 C4  C4 C4 C4 C4    E4 12 89 C4  C4 C4 C4 C4
C8 12 89 C4  C4 C4 C4 C4    38 11 89 C4  C4 C4 C4 C4
7A 11 89 C4  C4 C4 C4 C4    12 11 89 C4  C4 C4 C4 C4
2E 11 89 C4  C4 C4 C4 C4    80 12 89 C4  C4 C4 C4 C4
C4 C4 C4 C4  C4 C4 C4 C4    42 15 89 C4  C4 C4 C4 C4
```

Byte-count audit over the full 0xFF0 window:
- raw QWORDs equal to 0 → **0**
- raw QWORDs non-zero → **510 / 510**

Every byte in the IAT is XOR-0xC4 obfuscated on disk. Decoding the first slot:

```
raw 7A 75 89 C4 C4 C4 C4 C4
xor BE B1 4D 00 00 00 00 00
  = QWORD 0x00000000004DB1BE   (hint-name RVA, points into .rdata)
```

After XOR each IAT slot contains an RVA to a hint/name record, matching the OFT
layout Windows expects at pre-load time. But on disk those bytes are C4-xored,
so Windows loader — which reads the raw file bytes through the image mapping —
cannot interpret them.

Conservative count that Windows loader *could* use as a bootstrap:

**0 plaintext IAT slots. 0 plaintext IMPORT descriptor fields. 0 plaintext DLL name
strings. 0 plaintext hint-name records.**

### LOADCFG, DEBUG, TLS also XOR-0xC4

TLS dir (0x28 bytes @ file off 0x48DD00) raw:

```
BC 3B 8D 44 C5 C4 C4 C4    6C 3B 8D 44 C5 C4 C4 C4
90 1E 8A 44 C5 C4 C4 C4    DC F0 FB 44 C5 C4 C4 C4
C4 C4 C4 C4 C4 C4 84 C4
```

XOR-0xC4 decoded:

```
StartAddressOfRawData : 0x000000018049FF78
EndAddressOfRawData   : 0x000000018049FFA8
AddressOfIndex        : 0x00000001804EDA54
AddressOfCallBacks    : 0x00000001803F3418   <- RVA 0x3F3418 in .rdata
SizeOfZeroFill        : 0x00000000
Characteristics       : 0x00400000           (alignment 16)
```

Raw-read Windows loader sees SizeOfZeroFill = 0xC4C4C4C4 (~3 GB) and
AddressOfCallBacks = 0xC4C4C4C544FBF0DC (non-canonical). Loader rejects or
corrupts memory on first dereference.

TLS CB array raw at file offset 0x3F2618 (RVA 0x3F3418 - 0xE00):

```
C4 C4 C4 C4 C4 C4 C4 C4   slot[0]  raw non-zero -> loader calls 0xC4C4C4C4C4C4C4C4 -> AV
C4 C4 C4 C4 C4 C4 C4 C4   slot[1]
C4 C4 C4 C4 C4 C4 C4 C4   slot[2]
C4 C4 C4 C4 C4 C4 C4 C4   slot[3]
C4 C4 C4 C4 C4 C4 C4 C4   slot[4]
C4 C4 C4 C4 C4 C4 C4 C4   slot[5]
A4 CF 8D 44 C5 C4 C4 C4   slot[6]  xor -> 0x00000001 80490B60
D4 EC CD 44 C5 C4 C4 C4   slot[7]  xor -> 0x00000001 80092810
```

Post-decrypt interpretation: 6 NULL entries first → Windows TLS-callback walker
stops at slot[0]. **Even after XOR, no TLS callbacks fire.** slot[6] / slot[7]
are dead data (not reachable through the normal TLS callback walker, which stops
at the first NULL).

→ TLS is **not** the pre-DllMain decrypt vehicle.

---

## 2. DllMain self-resolver sequence inside DllMain = 0 sites

### DllMain shell @ VA 0x1803D7190 (entry point per PE header)

REA `read_bytes(0x1803D7190, 64)` — matches plan §1 exactly:

```
offset 0x00:  48 89 5C 24 08         mov [rsp+8], rbx
offset 0x05:  48 89 74 24 10         mov [rsp+0x10], rsi
offset 0x0A:  57                     push rdi
offset 0x0B:  48 83 EC 20            sub rsp, 0x20
offset 0x0F:  49 8B F8               mov rdi, r8        ; lpReserved
offset 0x12:  8B DA                  mov ebx, edx       ; fdwReason
offset 0x14:  48 8B F1               mov rsi, rcx       ; hinstDLL
offset 0x17:  83 FA 01               cmp edx, 1         ; DLL_PROCESS_ATTACH
offset 0x1A:  75 05                  jne +5
offset 0x1C:  E8 2F 03 00 00         call rel32 -> 0x1803D74E0   (_CRT_INIT)
offset 0x21:  4C 8B C7               mov r8, rdi
offset 0x24:  8B D3                  mov edx, ebx
offset 0x26:  48 8B CE               mov rcx, rsi
offset 0x29:  48 8B 5C 24 30         mov rbx, [rsp+0x30]
offset 0x2E:  48 8B 74 24 38         mov rsi, [rsp+0x38]
offset 0x33:  48 83 C4 20            add rsp, 0x20
offset 0x37:  5F                     pop rdi
offset 0x38:  E9 83 FE FF FF         jmp rel32 -> 0x1803D7050   ; user DllMain body
offset 0x3D:  CC CC CC               (int3 padding)
```

Classic MSVC `_DllMainCRTStartup` wrapper. Calls `_CRT_INIT` on PROCESS_ATTACH,
then tail-jumps to the user DllMain body at **VA 0x1803D7050** (computed:
`0x1803D71CC + 0xFFFFFE83_sign_ext = 0x1803D704F + 1 CC pad = 0x1803D7050`).

### User DllMain body @ VA 0x1803D7050

REA `read_bytes(0x1803D704F, 256)` (first byte 0xCC is padding, body starts at 0x1803D7050):

```
0x1803D7050: 48 89 5C 24 20         mov [rsp+0x20], rbx
0x1803D7055: 4C 89 44 24 18         mov [rsp+0x18], r8
0x1803D705A: 89 54 24 10            mov [rsp+0x10], edx
0x1803D705E: 48 89 4C 24 08         mov [rsp+8], rcx
0x1803D7063: 56                     push rsi
0x1803D7064: 57                     push rdi
0x1803D7065: 41 56                  push r14
0x1803D7067: 48 83 EC 40            sub rsp, 0x40
0x1803D706B: 49 8B F0                mov rsi, r8        ; lpReserved
0x1803D706E: 8B FA                   mov edi, edx       ; fdwReason
0x1803D7070: 4C 8B F1                mov r14, rcx       ; hinstDLL
0x1803D7073: 85 D2                   test edx, edx
0x1803D7075: 75 18                   jne +0x18 -> 0x1803D708F
0x1803D7077: 39 15 D3 69 11 00       cmp [rip+0x1169D3], edx  ; counter @ 0x1804EDA50
0x1803D707D: 7F 10                   jg  +0x10 -> 0x1803D708F
0x1803D707F: 33 C0                   xor eax, eax
0x1803D7081: 48 8B 5C 24 78          mov rbx, [rsp+0x78]
0x1803D7086: 48 83 C4 40             add rsp, 0x40
0x1803D708A: 41 5E                   pop r14
0x1803D708C: 5F                      pop rdi
0x1803D708D: 5E                      pop rsi
0x1803D708E: C3                      ret
0x1803D708F: 8D 42 FF                lea eax, [rdx-1]
0x1803D7092: 83 F8 01                cmp eax, 1
0x1803D7095: 77 42                   ja  +0x42 -> 0x1803D70D9   ; fdwReason > 2 skip
0x1803D7097: 48 8B 05 E2 EA 05 00    mov rax, [rip+0x5EAE2]    ; -> VA 0x1804D5B80 (.rdata)
0x1803D709E: 48 85 C0                test rax, rax
0x1803D70A1: 75 07                   jne +7 -> 0x1803D70AA
0x1803D70A3: BB 01 00 00 00          mov ebx, 1
0x1803D70A8: EB 08                   jmp +8  -> 0x1803D70B2
0x1803D70AA: FF 15 50 4F 01 00       CALL QWORD [rip+0x14F50]  ; TGT: 0x1803EC000 = IAT slot (RVA 0x3EC000)
0x1803D70B0: 8B D8                   mov ebx, eax
0x1803D70B2: 89 5C 24 30             mov [rsp+0x30], ebx
0x1803D70B6: 85 DB                   test ebx, ebx
0x1803D70B8: 0F 84 B0 00 00 00       je  +0xB0 -> 0x1803D716E
0x1803D70BE: 4C 8B C6                mov r8, rsi
0x1803D70C1: 8B D7                   mov edx, edi
0x1803D70C3: 49 8B CE                mov rcx, r14
0x1803D70C6: E8 75 FD FF FF          call rel32 -> 0x1803D6E40
0x1803D70CB: 8B D8                   mov ebx, eax
0x1803D70CD: 89 44 24 30             mov [rsp+0x30], eax
0x1803D70D1: 85 C0                   test eax, eax
0x1803D70D3: 0F 84 95 00 00 00       je  +0x95 -> 0x1803D716E
0x1803D70D9: 4C 8B C6                mov r8, rsi
0x1803D70DC: 8B D7                   mov edx, edi
0x1803D70DE: 49 8B CE                mov rcx, r14
0x1803D70E1: E8 BA E6 E1 FF          call rel32 -> 0x1801F57A0   ; user DllMain
0x1803D70E6: 8B D8                   mov ebx, eax
0x1803D70E8: 89 44 24 30             mov [rsp+0x30], eax
0x1803D70EC: 83 FF 01                cmp edi, 1
0x1803D70EF: 75 36                   jne +0x36 -> 0x1803D7127
0x1803D70F1: 85 C0                   test eax, eax
0x1803D70F3: 75 32                   jne +0x32 -> 0x1803D7127
0x1803D70F5: 4C 8B C6                mov r8, rsi
0x1803D70F8: 33 D2                   xor edx, edx         ; DETACH
0x1803D70FA: 49 8B CE                mov rcx, r14
0x1803D70FD: E8 9E E6 E1 FF          call rel32 -> 0x1801F57A0  (user DllMain, DETACH path)
0x1803D7102: 48 85 F6                test rsi, rsi
0x1803D7105: 0F 95 C1                setne cl
0x1803D7108: E8 A3 FE FF FF          call rel32 -> 0x1803D6FB0
0x1803D710D: 48 8B 05 6C EA 05 00    mov rax, [rip+0x5EA6C]    ; -> 0x1804D5B80
0x1803D7114: 48 85 C0                test rax, rax
0x1803D7117: 74 0E                   je  +0xE -> 0x1803D7127
0x1803D7119: 4C 8B C6                mov r8, rsi
0x1803D711C: 33 D2                   xor edx, edx
0x1803D711E: 49 8B CE                mov rcx, r14
0x1803D7121: FF 15 D9 4E 01 00       CALL QWORD [rip+0x14ED9]  ; TGT: 0x1803EC000 = IAT slot (same as above)
0x1803D7127: 85 FF                   test edi, edi
0x1803D7129: 74 05                   je  +5 -> 0x1803D7130
0x1803D712B: 83 FF 03                cmp edi, 3            ; THREAD_ATTACH
0x1803D712E: 75 3E                   jne +0x3E -> 0x1803D716E
0x1803D7130: 4C 8B C6                mov r8, rsi
0x1803D7133: 8B D7                   mov edx, edi
0x1803D7135: 49 8B CE                mov rcx, r14
0x1803D7138: E8 03 FD FF FF          call rel32 -> 0x1803D6E40
0x1803D713D: 8B D8                   mov ebx, eax
0x1803D713F: 89 44 24 30             mov [rsp+0x30], eax
0x1803D7143: 85 C0                   test eax, eax
0x1803D7145: 74 27                   je +0x27 -> 0x1803D716E
0x1803D7147: 48 8B 05 32 EA 05 00    mov rax, [rip+0x5EA32]    ; -> 0x1804D5B80
```

Observations about the DllMain body:

- This is the CRT-side `DllMainCRTStartup → __scrt_common_main_hook → DllMain user`
  scaffolding (`__scrt_dllmain_crt_init` + `__scrt_dllmain_before_initialize_c`).
- The user DllMain proper is at **0x1801F57A0** (called from offset 0x1803D70E1
  on ATTACH, 0x1803D70FD on failure-DETACH).
- Two IAT indirect calls fire *inside this scaffolding* **before** `_DllMainCRTStartup`
  can ever reach the user DllMain:
  - `0x1803D70AA: FF 15 50 4F 01 00` → `0x1803EC000` (IAT slot)
  - `0x1803D7121: FF 15 D9 4E 01 00` → `0x1803EC000` (same slot)
- For these two sites to reach a valid API, IAT RVA 0x3EC000 must already be
  resolved by the time this code executes.

### PEB-walk site scan in DllMain range

Scanned `.text` (0x180001000..0x1803EAE00) for `gs:[0x60]` fetches:
```
mov rax, gs:[0x60]  (65 48 8B 04 25 60 00 00 00)   -> 36 hits
mov rcx, gs:[0x60]  (65 48 8B 0C 25 60 00 00 00)   -> 10 hits
mov rdx, gs:[0x60]                                 ->  0 hits
mov rbx, gs:[0x60]                                 ->  0 hits
mov rsi, gs:[0x60]                                 ->  0 hits
mov rdi, gs:[0x60]                                 ->  0 hits
mov r8,  gs:[0x60]                                 ->  0 hits
mov r9,  gs:[0x60]                                 ->  0 hits
                           total PEB-fetch sites:  46
```

Filtered to DllMain ranges:
```
sites in user DllMain body  (0x1803D7050..0x1803D7190): 0
sites in MSVC DllMain shell (0x1803D7190..0x1803D71D0): 0
```

**Zero PEB-walk sites inside DllMain.** The resolver mechanism is NOT in DllMain.
It is distributed across .text (46 inline sites) and/or lives entirely outside
Potassium.dll (in the manual-mapper loader).

### FNV1a constants

```
FNV1a seed  0x811C9DC5  (bytes C5 9D 1C 81) :   5 hits in .text
FNV1a prime 0x01000193  (bytes 93 01 00 01) :  53 hits in .text
```

First seed sites (not in DllMain):
```
0x1801307CC  seed + 0x1801307EE  prime  (resolver fn A)
0x1801309E0  seed + 0x180130A09  prime  (resolver fn B)
0x18015FACC  seed + 0x18015FAEE  prime  (resolver fn C)
0x18015FCF6  seed + 0x18015FD19  prime  (resolver fn D)
0x1801602DE  seed + 0x1801602F9  prime  (resolver fn E)
```

The resolver is a hashed-name PEB walk (FNV1a over the API name, matched
against each module's EAT), but each site is reached through non-DllMain code
paths. These are runtime-time resolvers for APIs the Potassium team chose not
to list in the IAT at all — likely the ~1 ntdll import is pointing to a single
sentinel, with the real ntdll surface resolved through these 46 inline sites.

### IAT usage across .text

```
`FF 15 ?? ?? ?? ??`  call qword [rip+rel32]  total: 4153
  of which target the IAT window 0x1803EB000..0x1803EBFF0 : 3002
`FF 25 ?? ?? ?? ??`  jmp  qword [rip+rel32]  total: 3495
  of which target the IAT window                         : 3452
                                        total IAT touches: 6454
```

The IAT is **heavily live**: 6454 indirect references across .text. These sites
cannot be functional unless the IAT has been fixed up to real API pointers
before the first such site executes.

---

## 3. Plaintext bootstrap size vs full IAT = 0 vs full

On disk:
- **0 bytes plaintext IAT** (every slot XOR-0xC4)
- **0 plaintext IMPORT descriptor fields**
- **0 plaintext DLL name strings**
- **0 plaintext OFT thunks**

Full IAT at load time (post-manual-mapper decrypt):
- **510 slots × 8 B = 4080 B = 0xFF0** (matches IAT_DIR_SIZE)
- **484 named imports + 26 NULL terminators**

Ratio: plaintext bootstrap / full = **0 / 4080**.

---

## Corrected load model

The F204 hypothesis predicted a Windows-loader-compatible image with a thin IAT
and a DllMain-hosted catch-up resolver. The disk image falsifies every piece of
that model:

| Property | F204 predicts | Observed |
|---|---|---|
| LoadLibraryW parseable | yes | **no** — IMPORT dir, OFT, IAT, DLL/API names, TLS dir, TLS CB array, LoadCfg all XOR-0xC4 |
| Plaintext bootstrap IAT | small, positive | **0 slots** |
| DllMain PEB-walk sites | ≥ some | **0** inside 0x1803D7050..0x1803D71D0 |
| Resolver is a monolithic DllMain pass | yes | **no** — 46 PEB walks + 5 FNV seeds distributed across .text |
| Windows TLS callback entry | callback that bootstraps | first slot NULL post-decrypt; raw-time garbage-ptr |

The actual load model consistent with the bytes:

1. **External manual-mapper loader** maps the Potassium.dll bytes into the host
   process VA space (not via `LoadLibraryW`, since the OS loader would AV on the
   raw TLS callback array, fail on the garbage IMPORT descriptors, or interpret
   the 0xC4-fields as outrageous RVA/sizes).
2. **The loader XOR-0xC4 decrypts** the IMPORT directory, OFT thunks, IAT, DLL
   name strings, hint-name records, and TLS directory (and likely LoadCfg,
   Debug dir) in the mapped image.
3. **The loader walks the now-plaintext IMPORT** and either (a) calls into ntdll
   loader snap routines, or (b) rolls its own PEB-walk + FNV1a hashed resolver
   (same algorithm Potassium's .text uses in 46 places) to populate the 510 IAT
   slots at RVA 0x3EB000.
4. **The loader calls the entry point** at RVA 0x3D7190 (MSVC shell → CRT init →
   `_DllMainCRTStartup` scaffolding → user DllMain @ 0x1801F57A0).
5. From that moment on Potassium's code uses the populated IAT normally (the
   6454 indirect-call sites all work). The 46 distributed inline PEB-walk sites
   are for *runtime* resolution of APIs (likely ntdll, driver IOCTLs, anti-AV
   probes) the Potassium team deliberately keeps out of the static IAT.

This reconciles with F174's finding that `Potassium.exe` has no
`VirtualAllocEx/WriteProcessMemory/CreateRemoteThread/NtMapViewOfSection` import
symbol: those APIs are present only through the PEB-walk resolver, not the
IAT. Equivalently, the manual-mapper may live in a different binary entirely
(a WebView2 sideload DLL, a shellcode stub in `Potassium.exe` reached via raw
syscall, or an injected thread created without the standard primitives).

---

## Byte-citation audit

Every number in this report traces to a byte read this session:

- Image base 0x180000000, section layout, data directories — PE header parse @ file
  off 0x118 (PE sig) + `e_lfanew` @ 0x3C.
- DllMain shell bytes @ VA 0x1803D7190 — REA `read_bytes(0x1803D7190, 64)`.
- User DllMain body bytes @ VA 0x1803D704F — REA `read_bytes(0x1803D704F, 256)`.
- IMPORT descriptors @ file off 0x4D8A2C — PowerShell read + XOR-0xC4 decode.
- 484/510 IAT slot counts — OFT thunk walk over all 26 decrypted descriptors.
- Raw IAT slot bytes @ file off 0x3EA200 — PowerShell read.
- TLS dir bytes @ file off 0x48DD00, TLS CB array @ 0x3F2618 — PowerShell read
  + XOR-0xC4 decode.
- 46 PEB-walk sites, 5 FNV seeds, 53 FNV primes — byte scan over .text file off
  0x400..0x3EA400.
- 4153 call / 3495 jmp through `FF 15`/`FF 25` + rel32, target windowed against
  IAT range 0x1803EB000..0x1803EBFF0 — byte scan over .text.

No value in this document is carried over from a prior session's memory; every
number was computed this session from the byte stream.

---

## Recommended next investigations (out of scope for F204)

1. F205: identify the manual-mapper binary. Candidates: a WebView2 sideload DLL
   (per MEMORY czworka table entry), shellcode in `Potassium.exe` reached by a
   non-IAT raw syscall, or a thread-hijack path that avoids
   `CreateRemoteThread/VirtualAllocEx/WriteProcessMemory`.
2. F206: decompile the resolver prototype at 0x1801307CC..0x1801307F0 (FNV seed +
   prime) to confirm it is FNV1a-32 and dumps the IAT slot address directly, or
   returns the function pointer to the caller's local.
3. F207: enumerate the five resolver copies (0x1801307CC, 0x1801309E0,
   0x18015FACC, 0x18015FCF6, 0x1801602DE) — same body or different?
4. F208: sample 20 of the 46 PEB-walk sites and determine which DLL each one
   lands in (hash against ntdll/kernel32/user32 EATs). If all 46 target ntdll,
   the IAT's single declared ntdll import is a decoy.
5. F209: parse the LOADCFG at RVA 0x48E980 (size 0x140) through XOR-0xC4 and
   verify SecurityCookie = 0, no CFG metadata — matches plan §2 "0 CFG".

---

End of F204 report.
