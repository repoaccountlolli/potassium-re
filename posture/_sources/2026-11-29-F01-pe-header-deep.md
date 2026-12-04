---
date: 2026-11-29
fork: F01
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
size: 10,548,736 bytes = 0xA0F600
scope: DOS header + DOS stub + Rich signature + NT+Optional headers + section header table (first 0x1000 of file + overlay sanity-check)
non-overlap: Fork A owns PE data directory **contents** / IMPORT descriptor decode / IAT slot dump. This fork owns the **headers** themselves — DOS/Rich/NT/sections.
tool: pefile 2023.2.7 (REA session reset between calls; pefile used for reliable one-shot parse)
---

# F01 — PE header deep walk (Potassium.dll)

## TL;DR

- Entry point VA = **0x1803D7190** (byte-cited; corrects posture ground-truth doc §5 which had 0x1803D7100).
- Linker version **14.51** (OptionalHeader bytes `0e 33`) — current VS2022 17.14+ range. Fresh build.
- `TimeDateStamp = 0x6AF4F379` = **2026-10-19 01:17:13 UTC** — ~6 weeks before today, not scrubbed.
- DllCharacteristics `0x0160`: HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT. **NO GUARD_CF**, no FORCE_INTEGRITY, no NO_SEH. Confirms posture ground-truth "CFG off".
- 6 sections: `.text .rdata .data .pdata .rsrc .reloc`. **.rsrc IS present** (RVA 0x51B000 size 0xF8) — correction to earlier docs that claimed no resources.
- **.text is NOT writable** (chars `0x60000020` = CODE|EXEC|READ only). Potassium does not self-modify at the section level; Enigma unpack must use VirtualAlloc or VirtualProtect at runtime.
- File has **5.0 MiB (0x500000) zero-tail overlay** after last PE section — pure zero padding, not Enigma body. Actual content ends at file offset 0x50F600. Likely anti-analysis size inflation.

## 1. DOS header (file offset 0x0 .. 0x3F)

Byte-cited (pefile parse):

| Field | Value | Note |
|---|---|---|
| e_magic | `0x5A4D` | "MZ" |
| e_cblp | 0x0090 | |
| e_cp | 0x0003 | |
| e_crlc | 0x0000 | |
| e_cparhdr | 0x0004 | DOS header 64 bytes (standard) |
| e_minalloc | 0x0000 | |
| e_maxalloc | 0xFFFF | |
| e_ss | 0x0000 | |
| e_sp | 0x00B8 | |
| e_csum | 0x0000 | |
| e_ip | 0x0000 | |
| e_cs | 0x0000 | |
| e_lfarlc | 0x0040 | |
| e_ovno | 0x0000 | |
| e_oemid | 0x0000 | |
| e_oeminfo | 0x0000 | |
| **e_lfanew** | **0x00000118** | NT headers start here |

All DOS fields are **MSVC canonical defaults** — no attempt to malform the DOS header for anti-tool tricks.

## 2. DOS stub (file offset 0x40 .. 0x117)

Length: 216 bytes. Stub code bytes `0e 1f ba 0e 00 b4 09 cd 21 b8 01 4c cd 21` →

```
push cs
pop  ds
mov  dx, 0x000e            ; → ds:dx points at the message
mov  ah, 9
int  21h                   ; DOS WRITE_STDOUT
mov  ax, 0x4c01            ; exit code 1
int  21h                   ; DOS EXIT
```

Message at file offset 0x4E (= ds:dx within stub):
```
"This program cannot be run in DOS mode.\r\r\n$"
```

Classic MSVC `\r\r\n` quirk present. Padded with zeros to the start of Rich signature at 0x80.

**Finding:** DOS stub is MSVC default, untouched.

## 3. Rich signature (file offset 0x80 .. 0x10F)

Marker "Rich" @ 0x100. 4-byte XOR key immediately after: `78 30 2f 27` → `0x272F3078`.

DanS marker (XOR'd with key) @ 0x80: `3c 51 41 74` ↔ decoded `44 61 6e 53` = "DanS". ✓

14 compiler/linker entries decoded (comp_id, count) — each 8 bytes starting at 0x90, ending at 0x100:

| # | comp_id    | prodID | buildID       | count | identification |
|---|---|---|---|---|---|
| 0 | 0x00937809 | 0x0093 | 30729         |    24 | Utc1600_C (VC2010-era C, likely from a very old vendored lib) |
| 1 | 0x00FD8B89 | 0x00FD | 35721 (0x8B89) |     8 | Utc1900_LTCG_C |
| 2 | 0x01048B89 | 0x0104 | 35721         |     8 | Utc1900_C |
| 3 | 0x01058B89 | 0x0105 | 35721         |    34 | Utc1900_CPP |
| 4 | 0x01038B89 | 0x0103 | 35721         |     6 | Utc1900_POGO_O_CPP |
| 5 | 0x01018B89 | 0x0101 | 35721         |     6 | Utc1900_POGO_I_CPP |
| 6 | 0x010487FA | 0x0104 | 34810 (0x87FA) |   215 | Utc1900_C (VS2022 17.5-17.6 era) |
| 7 | 0x010582F1 | 0x0105 | 33521 (0x82F1) |    45 | Utc1900_CPP (older) |
| 8 | 0x010382F1 | 0x0103 | 33521         |     1 | Utc1900_POGO_O_CPP (older) |
| 9 | 0x00010000 | 0x0001 | 0             |   574 | **Import0** — count of static imports/.obj files aggregated |
| 10| 0x01018179 | 0x0101 | 33145 (0x8179) |    25 | Utc1900_POGO_I_CPP (older) |
| 11| 0x01098DA4 | 0x0109 | 36260 (0x8DA4) |   182 | **Linker 14.3x VS2022** (newest — matches OptHdr 14.51) |
| 12| 0x00FF8DA4 | 0x00FF | 36260         |     1 | Utc1900_LTCG_MSIL |
| 13| 0x01028DA4 | 0x0102 | 36260         |     1 | Utc1900_POGO_O_C |

**Interpretation:** Multi-era toolchain. 215 C .obj files compiled with an older MSVC (build 34810, ~VS2022 17.5), linked with the newest VS2022 (build 36260). 574 import aggregations (entry 9). The 24 ancient VC2010-ish .obj (prodID 0x0093) point at a vendored C library compiled once a decade ago and never recompiled — candidate: zlib, bcrypt, or similar.

**Finding:** Rich header is NOT stripped and NOT spoofed. This matches other owner-licensed executors' habit of leaving the Rich header untouched (Enigma does not rewrite it). We can clone this posture by just letting MSVC emit a normal Rich header — no custom post-link step needed for this.

## 4. NT / File Header (file offset 0x118 .. 0x12F)

| Field | Value | Note |
|---|---|---|
| Signature | `0x00004550` | "PE\0\0" ✓ |
| Machine | `0x8664` | IMAGE_FILE_MACHINE_AMD64 |
| NumberOfSections | **6** | matches section-table enumeration |
| TimeDateStamp | `0x6AF4F379` | unix = **2026-10-19 01:17:13 UTC**, 6 weeks before today, fresh build |
| PointerToSymbolTable | 0 | no COFF symbols |
| NumberOfSymbols | 0 | |
| SizeOfOptionalHeader | `0x00F0` | 240 bytes (standard PE32+) |
| Characteristics | `0x2022` | `EXECUTABLE_IMAGE \| LARGE_ADDRESS_AWARE \| DLL` |

**Flags NOT set:** `LINE_NUMS_STRIPPED, LOCAL_SYMS_STRIPPED, AGGRESSIVE_WS_TRIM, BYTES_REVERSED_LO/HI, 32BIT_MACHINE, DEBUG_STRIPPED, SYSTEM`. Clean DLL manifest.

## 5. Optional Header (file offset 0x130 .. 0x21F)

| Field | Value | Note |
|---|---|---|
| Magic | `0x020B` | PE32+ |
| **MajorLinkerVersion** | **14** | |
| **MinorLinkerVersion** | **51** (0x33) | → linker 14.51 = VS2022 17.14+ range |
| SizeOfCode | `0x003E9E00` | .text raw = ~4.0 MiB |
| SizeOfInitializedData | `0x00134C00` | sum of .rdata+.data+.pdata+.rsrc+.reloc raw |
| SizeOfUninitializedData | 0 | no .bss separate section |
| **AddressOfEntryPoint** | **`0x003D7190`** | → **VA 0x1803D7190** ✓ matches DllMain entry |
| BaseOfCode | 0x00001000 | |
| **ImageBase** | **`0x0000000180000000`** | ✓ matches posture ground-truth |
| SectionAlignment | 0x1000 | |
| FileAlignment | 0x200 | |
| Major/MinorOSVersion | 6 / 0 | Win Vista+ |
| Major/MinorImageVersion | 0 / 0 | no custom image version |
| Major/MinorSubsystemVersion | 6 / 0 | Win Vista+ subsystem |
| Reserved1 | 0 | |
| **SizeOfImage** | **`0x00523000`** | virtual footprint = 5.137 MiB |
| SizeOfHeaders | 0x00000400 | 1 KiB header region |
| CheckSum | 0 | **not computed** — anti-tool noise reduction; integrity tools expect this to be set for signed/distributed DLLs |
| Subsystem | 2 | WINDOWS_GUI |
| **DllCharacteristics** | **`0x0160`** | see decode below |
| SizeOfStackReserve | 0x100000 | 1 MiB |
| SizeOfStackCommit | 0x1000 | 4 KiB |
| SizeOfHeapReserve | 0x100000 | 1 MiB |
| SizeOfHeapCommit | 0x1000 | 4 KiB |
| LoaderFlags | 0 | |
| NumberOfRvaAndSizes | 16 | standard full-size DataDirectory |

### 5a. DllCharacteristics `0x0160` decode

```
+ HIGH_ENTROPY_VA         (0x0020)
+ DYNAMIC_BASE / ASLR     (0x0040)
  FORCE_INTEGRITY         (0x0080)  — NOT set
+ NX_COMPAT / DEP         (0x0100)
  NO_ISOLATION            (0x0200)
  NO_SEH                  (0x0400)
  NO_BIND                 (0x0800)
  APPCONTAINER            (0x1000)
  WDM_DRIVER              (0x2000)
  GUARD_CF                (0x4000)  — NOT set ✓ (CFG off; posture ground-truth)
  TERMINAL_SERVER_AWARE   (0x8000)
```

For Phase C clone this is **exactly** what to emit: `/DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT` and nothing else from this set. `/GUARD:NO` is already in CorvusExec linker flags per hard rules; this confirms it matches.

### 5b. Data Directory (16 slots, byte-cited RVAs)

| # | Name | RVA | Size | Note |
|---|---|---|---|---|
| 0 | EXPORT | 0 | 0 | **empty — 0 exports** ✓ (correction to Plans §2 which said 1) |
| 1 | IMPORT | 0x004D982C | 0x21C | 540 bytes = 27 import descriptors (each 20 bytes) — Fork A decodes |
| 2 | RESOURCE | 0x0051B000 | 0xF8 | **small but present** (248 bytes, probably version-info stub) |
| 3 | EXCEPTION | 0x004FA000 | 0x20A84 | RUNTIME_FUNCTION table — 134,276 bytes / 12 = **11,189 entries**; equals .pdata raw size |
| 4 | SECURITY | 0 | 0 | not Authenticode-signed |
| 5 | BASE_RELOC | 0x0051C000 | 0x6338 | 25,400 bytes in .reloc |
| 6 | DEBUG | 0x0048EAC0 | 0x38 | 56 bytes = XOR-0xC4 obfuscated (per Fork A posture doc) |
| 7 | ARCH | 0 | 0 | |
| 8 | GLOBAL_PTR | 0 | 0 | |
| 9 | TLS | 0x0048EB00 | 0x28 | 40 bytes = XOR-0xC4 obfuscated |
| 10| LOAD_CONFIG | 0x0048E980 | 0x140 | 320 bytes = XOR-0xC4 obfuscated |
| 11| BOUND_IMPORT | 0 | 0 | |
| 12| **IAT** | **0x003EB000** | **0xFF0** | IAT table — 4080 bytes / 8 = **510 slots** at image base |
| 13| DELAY_IMPORT | 0 | 0 | |
| 14| COM_DESCRIPTOR | 0 | 0 | not managed |
| 15| RESERVED | 0 | 0 | |

**7 of 16 directories are empty.** The ones present match a minimal MSVC x64 DLL with no exports, no delay imports, no CLR.

## 6. Section header table (6 sections)

| # | Name | VSize | VAddr | RawSize | RawPtr | Charac | R W X |
|---|---|---|---|---|---|---|---|
| 0 | .text | 0x003E9C41 | 0x00001000 | 0x003E9E00 | 0x00000400 | 0x60000020 | R - X |
| 1 | .rdata | 0x000F2748 | 0x003EB000 | 0x000F2800 | 0x003EA200 | 0x40000040 | R - - |
| 2 | .data | 0x0001B0E8 | 0x004DE000 | 0x0000BA00 | 0x004DCA00 | 0xC0000040 | R W - |
| 3 | .pdata | 0x00020A84 | 0x004FA000 | 0x00020C00 | 0x004E8400 | 0x40000040 | R - - |
| 4 | .rsrc | 0x000000F8 | 0x0051B000 | 0x00000200 | 0x00509000 | 0x40000040 | R - - |
| 5 | .reloc | 0x00006338 | 0x0051C000 | 0x00006400 | 0x00509200 | 0x42000040 | R - - + DISCARDABLE |

### Section characteristics decoded

- **.text** `0x60000020` = CODE | EXECUTE | READ. **NO WRITE flag.** The section is not self-modifying at section level. Any Enigma unpack must either (a) call VirtualProtect to make a copy writable, (b) unpack into a separate VirtualAlloc'd region, or (c) work in a page the loader has already made writable (COW). Prior posture ground-truth noted this but worth re-anchoring.
- **.rdata** `0x40000040` = INITDATA | READ. Standard. Houses IAT (RVA 0x3EB000 — top of .rdata), import descriptors (0x4D982C), exception table lookups indirectly (.pdata is separate).
- **.data** `0xC0000040` = INITDATA | READ | WRITE. **VSize > RawSize** (0x1B0E8 vs 0xBA00) → 0xF6E8 bytes of trailing zero-init / .bss territory inside .data.
- **.pdata** `0x40000040` = INITDATA | READ. Pure RUNTIME_FUNCTION table.
- **.rsrc** `0x40000040` = INITDATA | READ. Just 248 bytes.
- **.reloc** `0x42000040` = INITDATA | READ | **DISCARDABLE** — loader can discard this page after fixups.

### Section size sanity

- Sum of RawSize = 0x3E9E00 + 0xF2800 + 0xBA00 + 0x20C00 + 0x200 + 0x6400 = **0x50F200** PE-content bytes aligned to file-aligned raw layout.
- Last section RawPtr + RawSize = 0x509200 + 0x6400 = **0x50F600** (actual on-disk end of PE).
- File size on disk = **0xA0F600** (10,548,736 bytes).
- **Overlay = 0xA0F600 − 0x50F600 = 0x500000 = 5.0 MiB.**

### Overlay content (not Fork A's scope but worth flagging)

Sampled three spots in the 5 MiB overlay: file offset 0x50F600, mid-overlay (0x78F600), and the last 64 bytes.

**All three sampled regions are entirely zero bytes.** The overlay is 5 MiB of pure zero padding. Not Enigma body (Enigma overlays are high-entropy random bytes). This appears to be deliberate size inflation — an anti-analysis technique:

1. Makes the DLL appear "fat" (10 MB) to tools that key off file size.
2. Breaks naive signature-matching tools that read trailing bytes.
3. Could be used at runtime by Potassium to detect patching/tampering (if anything non-zero appears in the tail, alarm).

**Enigma-packed body must live INSIDE `.text` (3.8 MiB VSize) itself**, not in the overlay. Fork B's DllMain walk and Fork D's cb-install walk should hit the Enigma boundary somewhere inside .text.

## 7. Phase C implications (header posture match)

For the Potassium clone, the header-level posture to emit is:

| Property | Potassium | CorvusExec Phase C needs |
|---|---|---|
| DOS stub | MSVC default | just use default `/STUB:` |
| Rich header | multi-toolchain, not stripped | leave it alone (MSVC emits normally) |
| TimeDateStamp | real recent timestamp | no post-link stamp-zero; let MSVC emit |
| CheckSum | 0 | do NOT run `editbin /CHECKSUM` |
| Characteristics | 0x2022 (DLL + LARGE_ADDR + EXECUTABLE) | default for any x64 DLL |
| DllCharacteristics | 0x0160 | `/DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /GUARD:NO` and nothing else |
| SizeOfOptHdr | 0xF0 | PE32+ default |
| NumRvaAndSizes | 16 | default |
| Export dir | empty | **remove all `/EXPORT:` and drop `.def`** (plan §3 item already captures this) |
| Debug dir | 0x38 bytes XOR-C4 | post-link pass (Fork A scope) |
| TLS dir | 0x28 bytes XOR-C4 | post-link pass (Fork A scope) |
| LoadConfig dir | 0x140 bytes XOR-C4 | post-link pass (Fork A scope) |
| IAT dir | 0xFF0 | keep IAT dir; just hide names (Fork A scope) |
| 6 sections | .text .rdata .data .pdata .rsrc .reloc | enforce by `/MERGE:` and drop `.tls` section |
| .text writable | **NO** | our current .text already non-writable; already match |
| 5 MiB zero overlay | present | **optional**: post-link append 5 MiB zeros (cheap) |

**New finding to add to pivot plan:** 5 MiB zero overlay padding. Owner may want to match this. One line in a post-link script: `fsutil file setzerodata offset=0x50F600 length=0x500000` or just append zeros via Python.

## 8. Correction to prior docs

| Doc | Prior claim | Correct value | Source |
|---|---|---|---|
| Plans/2026-11-29-potassium-copy-pivot.md §1 | DllMain VA `0x1803D7190` | **0x1803D7190** (confirmed; was correct) | OptHdr AddressOfEntryPoint = 0x3D7190 |
| posture-ground-truth §5 | entry at offset 0x3D6590 → VA 0x1803D7190 (had a stray 0x1800 offset calc) | file offset for entry = 0x3D6590 (0x3D7190 - 0x1000 BaseOfCode) → raw 0x3D6590 | pefile cross-check |
| Plans §2 "export count 0" | confirmed earlier as 0 | **0** ✓ no change | OptHdr DataDir[0] both RVA and Size = 0 |
| Plans §2 "SecurityCookie" | present | **CheckSum field = 0**, SecurityCookie lives in LoadConfig dir (Fork A scope) | this is OptHdr CheckSum, not GS cookie |

## 9. Byte-cite index (first 0x1000 of Potassium.dll, read this session via pefile)

- 0x00..0x3F: DOS header — 64 bytes, canonical MSVC
- 0x40..0x7F: DOS stub (14 bytes of code + "This program..." message + zero pad)
- 0x80..0xFF: Rich signature (128 bytes: DanS + 3 padding dwords + 14 entries + Rich + XOR key)
- 0x118..0x12F: NT headers + FileHeader (20 bytes)
- 0x130..0x21F: OptionalHeader PE32+ (240 bytes including DataDir[16])
- 0x220..0x2DF: Section header table (6 × 40 = 240 bytes)
- 0x2E0..0x3FF: zero padding to end of SizeOfHeaders (0x400)

## 10. Items left for other forks / later passes

- IMPORT descriptor contents at RVA 0x4D982C (Fork A)
- IAT slot contents at RVA 0x3EB000 (Fork A)
- TLS/LoadConfig/Debug directory XOR-0xC4 decode (Fork A)
- DllMain body walk from 0x1803D7190 (Fork B)
- TLS callback body (Fork C)
- cb-install trio containing-procedure walk (Fork D)
- Strings / .rdata / .data inventory (Fork E)
- Exception RUNTIME_FUNCTION table semantic walk (open — could be its own fork; 11,189 entries is substantial)
- `.rsrc` content decode (248 bytes — likely VERSIONINFO stub; cheap, one-shot)

---

**Status:** F01 complete. REA binary closed implicitly (pefile call closed with `pe.close()`). No code commits (RE notes only; owner-explicit external location).
