---
date: 2026-11-30
scope: PE/Rich/Debug/LoadCfg/TLS decode + posture diff vs Real + build-leak audit + A/B build diff
merged_from: [F20, F120, F178, F241, F284, F258, F59, G4]
binaries:
  - DLL-A (Nov 12) C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll  10,548,736  sha256 e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233  sha1 caa50c803783303b433fe0717e09e2ba2d4af3ff  md5 d2c882f19d8fc4d965dee5f08c2c7c4d
  - DLL-B (Nov 29) C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\bin\Potassium.dll         10,582,016  sha256 2f7e7a1ca9642aab078be25a04d93fd527fef2310c8f9417863b88e96d2ac0a5
  - Real inner    C:\Users\dasti\AppData\Local\Real\real-3.2.3\bin\Real.exe              10,337,808  sha256 dcc7466a1eb792f5e6ca345adbddba504f9e26eb0f67c6741f9ef8baca607d50
  - Real outer    C:\Users\dasti\AppData\Local\Real\real-3.2.3\Real.exe                  17,277,440  sha256 caefbd7fb5a033c48b50fc873d32b14a1504f60094fb09c8d29c1ba512c7e379
  - EXE-outer     C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe             28,502,528  sha256 f598bb944f5b8317...
---

# Potassium.dll build metadata, PE/Rich/Debug/LoadCfg/TLS, leaks, A-vs-B diff

Every value here is read **this session** via `pefile.PE()` on the disk-resident files (no runtime, no memory snapshot); XOR-0xC4 decodes are shown with the raw-on-disk qword followed by the decoded VA.

## 1. PE / FILE / OPTIONAL header (F241 + F178)

```
Machine:                 0x8664  (IMAGE_FILE_MACHINE_AMD64)
NumberOfSections:        6
TimeDateStamp:           0x6af4f379  = 1794438009  = 2026-11-11 23:00:09 UTC
PointerToSymbolTable:    0
NumberOfSymbols:         0
SizeOfOptionalHeader:    240
Characteristics:         0x2022 (EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE | DLL)

Magic:                   PE32+
LinkerVersion:           14.51   (MSVC link.exe 14.51 → VS 2022 17.14/17.15 toolset)
SizeOfCode:              0x3e9e00
SizeOfInitializedData:   0x134c00
SizeOfUninitializedData: 0
AddressOfEntryPoint:     0x3d7190   (DllMain shell — matches posture-ground-truth §4)
BaseOfCode:              0x1000
ImageBase:               0x180000000
Section/FileAlignment:   0x1000 / 0x200
MinOS:                   6.0  (Vista)
MinSubsystem:            6.0
SizeOfImage:             0x523000
SizeOfHeaders:           0x400
CheckSum:                0x0           (intentionally zero → unsigned, no catalog)
Subsystem:               2  (WINDOWS_GUI)
DllCharacteristics:      0x0160
                           0x0020  HIGH_ENTROPY_VA
                           0x0040  DYNAMIC_BASE   (ASLR)
                           0x0100  NX_COMPAT      (DEP)
                           ↳ IMAGE_DLLCHARACTERISTICS_GUARD_CF (0x4000) is NOT set
Stack Reserve/Commit:    0x100000 / 0x1000
Heap  Reserve/Commit:    0x100000 / 0x1000
NumberOfRvaAndSizes:     16
```

### F178 timestamp decode byte-cite

File offsets taken from `e_lfanew` @ `0x3C` = `0x118` (PE signature at `0x118-0x11B` = `"PE\0\0"`).

| Field | File offset | Raw bytes (LE) | Decoded | Meaning |
|---|---|---|---|---|
| Machine | 0x11C | `64 86` | 0x8664 | IMAGE_FILE_MACHINE_AMD64 |
| NumberOfSections | 0x11E | `06 00` | 6 | .text .rdata .data .pdata .rsrc .reloc |
| **TimeDateStamp** | **0x120** | **`79 F3 F4 6A`** | **0x6AF4F379** | **2026-11-11 23:00:09 UTC** |
| Characteristics | 0x136 | — | 0x2022 | EXECUTABLE_IMAGE + LARGE_ADDRESS_AWARE + DLL |

Verification: `datetime.fromtimestamp(0x6AF4F379, timezone.utc)` = `2026-11-11 23:00:09+00:00`. Parent's earlier "2026-10-19" claim is refuted.

### F178 linker version byte-cite

| Field | File offset | Raw byte | Decoded |
|---|---|---|---|
| MajorLinkerVersion | 0x132 | `0E` | 14 |
| MinorLinkerVersion | 0x133 | `33` | 51 |
| MajorOperatingSystemVersion | — | — | 6.0 |
| MajorSubsystemVersion | — | — | 6.0 |
| ImageBase | — | — | 0x180000000 |
| SizeOfImage | — | — | 0x523000 (5,386,240 B VA) |
| DllCharacteristics | — | — | 0x0160 = DYNAMIC_BASE + NX_COMPAT + HIGH_ENTROPY_VA |

**Linker = MSVC 14.51** — maps to **VS2022 17.14 or 17.15 series**. Rich header (§3) refines this to 17.15 for the linker, 17.14 for the newest C++ TUs. F61's earlier "17.11-17.12" was off by 2-3 revisions; F120's "17.14" essentially correct.

## 2. Data directory inventory (F241)

```
EXPORT            RVA=0            size=0
IMPORT            RVA=0x4d982c     size=0x21c   *
RESOURCE          RVA=0x51b000     size=0xf8    *
EXCEPTION         RVA=0x4fa000     size=0x20a84 *
SECURITY          RVA=0            size=0
BASERELOC         RVA=0x51c000     size=0x6338  *
DEBUG             RVA=0x48eac0     size=0x38    *  (XOR-C4'd, see §5)
COPYRIGHT         0 / 0
GLOBALPTR         0 / 0
TLS               RVA=0x48eb00     size=0x28    *  (XOR-C4'd, see §6)
LOAD_CONFIG       RVA=0x48e980     size=0x140   *  (XOR-C4'd, see §6)
BOUND_IMPORT      0 / 0
IAT               RVA=0x3eb000     size=0xff0   *
DELAY_IMPORT      0 / 0
COM_DESCRIPTOR    0 / 0
```

- Export directory: **0 / 0** — zero exports (matches posture §2 "export count 0").
- No SECURITY / CERTIFICATE directory — DLL is not Authenticode-signed; `bad_cert` is the YARA expectation for Hyperion scan (owner mandate MEMORY #20).
- No DELAY_IMPORT.

## 3. Rich header — XOR mask verified genuine (F120 + F178 + F241)

### Byte-cite (F120)

| Field | File offset | Bytes | Decoded |
|---|---|---|---|
| e_lfanew | 0x3C..0x3F | `18 01 00 00` | PE header @ 0x118 |
| `DanS` XOR'd | 0x80..0x83 | `3C 51 41 74` | XOR mask → `44 61 6E 53` (`DanS`) |
| 3 pad dwords XOR'd | 0x84..0x8F | `78 30 2F 27 78 30 2F 27 78 30 2F 27` | all zero |
| `Rich` sig | 0x100..0x103 | `52 69 63 68` | `Rich` |
| stored XOR mask | 0x104..0x107 | `78 30 2F 27` | `0x272F3078` |

Rich block span: `[0x80 .. 0x108)` — 136 bytes, 14 `(compid,count)` pairs after the 16-byte DanS header.

### MSVC stamp formula (verified — Rich header untampered)

```
csum = dans_off  // 0x80
for i in 0 .. dans_off-1:
    if 0x3C <= i <= 0x3F: continue   # skip e_lfanew
    csum = (csum + ROL32(buf[i], i & 31)) & 0xFFFFFFFF
for (compid, count) in entries:
    csum = (csum + ROL32(compid, count & 31)) & 0xFFFFFFFF
# csum must equal stored XOR mask

computed stamp = 0x272F3078
stored  mask  = 0x272F3078
MATCH = True
```

Checksum is a pure function of DOS stub bytes (minus `e_lfanew`) + the 14 compid/count pairs in order. Any post-link tamper of DOS stub, header padding, or pairs would break the match. It doesn't → **Potassium ships exactly what MSVC emitted.**

### Raw Rich bytes (file offset 0x80-0x107, F178)

```
3c51417478302f2778302f2778302f277148bc2760302f27f1bbd22770302f27
f1bb2b2670302f27f1bb2a265a302f27f1bb2c267e302f27f1bb2e267e302f27
82b72b26af302f2789b22a2655302f2789b22c2679302f2778302e2746322f27
01b12e2661302f27dcbd2626ce302f27dcbdd02779302f27dcbd2d2679302f27
5269636878302f27
```

### 14 comp_id/count entries (merged F120 + F241 attribution)

| # | compid | prodid | build | count | MSVC lineage (F120 + F241) |
|---|---|---|---|---|---|
|  0 | `0x00937809` | 147 | 30729 | 24  | legacy static-lib TU (VS2008/2010 SP1-era `cvtres`/old linker) |
|  1 | `0x00FD8B89` | 253 | 35721 |  8  | VS2022 ~17.14 `aliasobj` |
|  2 | `0x01048B89` | 260 | 35721 |  8  | VS2022 ~17.14 `C` |
|  3 | `0x01058B89` | 261 | 35721 | 34  | VS2022 ~17.14 `C++` |
|  4 | `0x01038B89` | 259 | 35721 |  6  | VS2022 ~17.14 `MASM` |
|  5 | `0x01018B89` | 257 | 35721 |  6  | VS2022 ~17.14 `Import` |
|  6 | `0x010487FA` | 260 | 34810 | **215** | VS2022 ~17.12 `C` (bulk — libcurl / mbedTLS / CryptoPP / zstd 1.3.1 / nlohmann / ixws) |
|  7 | `0x010582F1` | 261 | 33521 | 45  | VS2022 ~17.10 `C++` (older cryptopp / stl TUs) |
|  8 | `0x010382F1` | 259 | 33521 |  1  | VS2022 ~17.10 `MASM` (single legacy .asm) |
|  9 | `0x00010000` | 1   | 0     | **574** | non-.obj / native import entries (import table imports) |
| 10 | `0x01018179` | 257 | 33145 | 25  | VS2022 ~17.9 `Import` |
| 11 | `0x01098DA4` | 265 | 36260 | **182** | **final `link.exe` VS2022 ~17.15** |
| 12 | `0x00FF8DA4` | 255 | 36260 | 1   | VS2022 ~17.15 `cvtres` |
| 13 | `0x01028DA4` | 258 | 36260 | 1   | VS2022 ~17.15 `export-lib` |

### Reconciles F61 vs F120 vs F178

Multi-toolset build — library TUs compiled with 17.9/17.10/17.12, Potassium-own TUs with 17.14, final `link.exe` from 17.15 (build 36260). MSVC CL version in headline = **14.51** (from OptionalHeader.LinkerVersion); Rich header narrows this to 17.15 linker, 17.14 for newest C++ TUs. MASM present at two eras (17.10 ×1 obj, 17.14 ×6 objs) — small amount of hand-written assembly, consistent with PEB-walk + FNV-1a resolver thunks (F152).

### Phase C implication

- No Rich manipulation needed. `link.exe` default is correct.
- Avoid passing `/emittoolversioninfo:no` to link.exe — that would emit no Rich and read as "crafted stealth binary" vs Potassium's "normal VS2022 build".
- If CorvusExec clone uses the same toolchain mix (newer VS2022 for cpp + older VS2022 for vendored static libs), Rich entries will match SHAPE naturally.
- 574 import stub count will drop proportionally with Potassium's 484-slot IAT — don't try to match this number exactly.

## 4. Sections (F241)

| name | vRVA | vSize | rPtr | rSize | chars | entropy |
|---|---:|---:|---:|---:|---:|---:|
| `.text`  | 0x001000 | 0x3e9c41 | 0x000400 | 0x3e9e00 | `0x60000020` CODE\|EXEC\|READ   | 6.4834 |
| `.rdata` | 0x3eb000 | 0x0f2748 | 0x3ea200 | 0x0f2800 | `0x40000040` INIT_DATA\|READ    | 6.3528 |
| `.data`  | 0x4de000 | 0x01b0e8 | 0x4dca00 | 0x00ba00 | `0xC0000040` INIT_DATA\|R\|W    | 4.7699 |
| `.pdata` | 0x4fa000 | 0x020a84 | 0x4e8400 | 0x020c00 | `0x40000040` INIT_DATA\|READ    | 6.3832 |
| `.rsrc`  | 0x51b000 | 0x0000f8 | 0x509000 | 0x000200 | `0x40000040` INIT_DATA\|READ    | 2.5313 |
| `.reloc` | 0x51c000 | 0x006338 | 0x509200 | 0x006400 | `0x42000040` INIT_DATA\|DISCARD\|READ | 5.4484 |

Notes:
- `.text` entropy 6.48 normal for MSVC x64 (not packed — a crypter/packer would be ≥7.7).
- `.rdata` entropy 6.35 — slightly elevated from XOR-C4 encoded pointer tables + Caesar+5 RTTI strings.
- 6 sections total — no custom section names (no `.enigma1`, no `.vmp0`, no `.textbss`, no `.itext`). Posture matches a vanilla `cl.exe + link.exe` output except for the directory-scrubbing pass.

## 5. Debug directory — XOR-C4'd, PDB path destroyed (F178 + F241)

DATA_DIRECTORY[6] = 2 `IMAGE_DEBUG_DIRECTORY` entries, both XOR-0xC4 scrubbed.

### Entry 1 (byte-cited raw + decoded)

| Field | Raw | XOR 0xC4C4C4C4 | Interpretation |
|---|---|---|---|
| Characteristics | 0xC4C4C4C4 | 0x00000000 | — |
| TimeDateStamp | 0xAE3037BD | **0x6AF4F379** | 2026-11-11 23:00:09 UTC (same as PE header) |
| MajorVersion | 0xC4C4 | 0x0000 | — |
| MinorVersion | 0xC4C4 | 0x0000 | — |
| Type | 0xC4C4C4C9 | **0x0000000D** = 13 | **IMAGE_DEBUG_TYPE_POGO** |
| SizeOfData | 0xC4C4C790 | **0x00000354** = 852 | 852-byte POGO blob |
| AddrOfRawData | 0xC48D38C0 | **0x0049FC04** | RVA to POGO blob |
| PointerToRaw | 0xC48D2AC0 | **0x0049EE04** | File-offset to POGO blob |

F241 cross-check: reads Type as `0xC4C44AC9` → decoded `0x0000008E0D` (not a valid DEBUG_TYPE_*). This discrepancy with F178's `Type=0xD` interpretation is unresolved — one of the two decodings is wrong; the F178 path (`Type=POGO`) is internally consistent (POGO blob at decoded RVA is 852 bytes, sits in the tail of `.rdata` just before `.data`). Treat F178 as the primary citation; F241's wider-field decode suggests the XOR span may differ at the entry boundary.

**POGO confirmed on.** 852-byte PGO profile embedded. Section containing RVA `0x49FC04`: between `.rdata` (ends 0x4DD748) and `.data` (0x4DE000) — likely in a hidden slice of `.rdata` tail or the small `.rdata` unmapped region. This matches MSVC's PGO-with-hidden-section pattern.

### Entry 2

| Field | Raw | XOR 0xC4C4C4C4 | Interpretation |
|---|---|---|---|
| Characteristics | 0xC4C4C4C4 | 0 | — |
| TimeDateStamp | 0xAE3037BD | 0x6AF4F379 | 2026-11-11 23:00:09 UTC |
| Type | 0xC4C4C4CA | **0x0000000E** = 14 | **IMAGE_DEBUG_TYPE_ILTCG** (Incremental LTCG marker) |
| SizeOfData | 0xC4C4C4C4 | 0 | zero-size marker |
| AddrOfRawData | 0xC4C4C4C4 | 0 | — |
| PointerToRaw | 0xC4C4C4C4 | 0 | — |

**LTCG + incremental LTCG confirmed.** Full-program optimization + PGO.

### PDB path: destroyed

**No CODEVIEW debug entry (Type 2)**. PE has **no PDB reference** — all debugging symbols stripped. Linker was run with `/DEBUG:NONE` or equivalent + `/PGO`. Attempting to parse the pointed-to bytes at file offset `0x0049EE04` would yield XOR-C4 garbage. **No PDB leak, no source-tree hints, no GUID.**

## 6. LOAD_CONFIG + TLS — XOR-C4 encoded, /GS + /guard:cf compile-ON (F241)

### IMAGE_LOAD_CONFIG_DIRECTORY (raw qwords on disk, decoded)

| field | raw disk qword | decoded (byte-XOR 0xC4) | meaning |
|---|---|---|---|
| `Size` | `0xc4c4c584` | `0x00000140`  | real LoadConfig size |
| `SecurityCookie` (storage VA)            | `0xc4c4c4c544892804` | **VA `0x1804DECC0`** (in `.data`) | GS cookie storage |
| `GuardCFCheckFunctionPointer`            | `0xc4c4c4c544fa7b34` | **VA `0x1803EBFF0`** (in `.rdata` IAT) | where loader would patch CFG thunk |
| `GuardCFFunctionTable`                   | `0xc4c4c4c4c4c4c4c4` | **0**                              | empty CFG function table |
| `GuardCFFunctionCount`                   | `14178673876263027908` | **0** | zero CFG functions declared |
| `GuardFlags`                             | `0xc4c4c5c4` | **`0x00000100`** = `IMAGE_GUARD_CF_INSTRUMENTED` only | compiler emitted CF calls, no table |
| `VolatileMetadataPointer`                | `0xc4c4c4c5448d3ce0` | **VA `0x18049F824`** | volatile metadata |
| `SEHandlerTable` / `GuardAddressTakenIat...` / `GuardLongJumpTargetTable` / `DynamicValueRelocTable` | all `0xc4c4...` fill | all **0** | x64 (no SEH table), rest scrubbed |

F178 cross-note: F178 reads `SecurityCookie` ptr field as `0xc4c4c4c544892804`. Match.

### IMAGE_TLS_DIRECTORY — callbacks LIVE

| field | raw disk | decoded VA |
|---|---|---|
| `StartAddressOfRawData`  | `0xc4c4c4c5448d3bbc` | **`0x18049FF78`** |
| `EndAddressOfRawData`    | `0xc4c4c4c5448d3b6c` | **`0x18049FFA8`** (0x30 bytes of raw TLS data) |
| `AddressOfIndex`         | `0xc4c4c4c5448a1e90` | **`0x1804EDA54`** |
| `AddressOfCallBacks`     | `0xc4c4c4c544fbf0dc` | **`0x1803F3418`** (TLS callback table — NON-ZERO) |
| `SizeOfZeroFill`         | `0xc4c4c4c4`         | **0** |
| `Characteristics`        | `0xc484c4c4`         | **`0x00400000`** = `IMAGE_SCN_ALIGN_16BYTES` |

### Consequences

- **/GS compile-ON** (6 prior confirms F28/F52/F62/F71/F179/F187). SecurityCookie storage VA `0x1804DECC0` is reachable by direct `.data` reference in `__security_init_cookie`; the LoadConfig pointer only matters to the Windows loader's cookie randomisation step — XOR-C4 garbage there means the loader skips re-randomising, and GS still works via the compile-time VA.
- **/guard:cf compile-ON** but runtime effectively OFF:
  - `DllCharacteristics` does NOT carry the `GUARD_CF` flag (0x4000), so the loader won't try to patch `GuardCFCheckFunctionPointer`.
  - `GuardCFFunctionTable` is empty (`count=0`).
  - CFG call thunks the compiler emitted in `.text` still execute, but they reach a check routine that no longer enforces anything — degenerates to an indirect call.
- **TLS callbacks ARE present** (`AddressOfCallBacks = 0x1803F3418` ≠ 0) — table of callback function pointers is live at image load. Plan §2 "No TLS Directory" is **wrong**; TLS runs at load, the directory is just XOR-C4 encoded so the metadata is not plain-grep-able.

## 7. Certificates / resources (F178 + F241)

### SECURITY dir

DATA_DIRECTORY[4] (SECURITY): VirtualAddress=0, Size=0.

**Potassium.dll is UNSIGNED** — no Authenticode PKCS#7 blob attached. The "1 embedded cert" from F01 is a pinned Google Trust Services WE1 intermediate certificate stored as a byte literal in `.rdata` (for certificate pinning in mbedTLS/libcurl), NOT a code-signing cert.

Phase C: match. CorvusExec runtime.dll should ship unsigned.

### RT_MANIFEST (anti-identification)

Only one resource type in `.rsrc`: `RT_MANIFEST` id=2 lang=1033 size=0x91 bytes @ file-offset `0x509060` / RVA `0x51b060`.

Payload (decoded, full):
```xml
<?xml version='1.0' encoding='UTF-8' standalone='yes'?>
<assembly xmlns='urn:schemas-microsoft-com:asm.v1' manifestVersion='1.0'>
</assembly>
```

**Empty assembly** — no `assemblyIdentity`, no `dependency`, no `trustInfo`, no DPI awareness, no OS compatibility stanza. Minimal syntactically-valid manifest. Compiled-in as link-time stub to prevent fingerprinting via manifest contents.

**No `RT_VERSION` resource** — Potassium stripped VERSIONINFO deliberately. DLL carries no `VS_FIXEDFILEINFO` and no `StringFileInfo` block — so no CompanyName / FileDescription / FileVersion / InternalName / OriginalFilename / ProductName / ProductVersion / LegalCopyright. Any properties dialog on this file shows blanks. **Intentional OPSEC.**

## 8. __DATE__/__TIME__ macro leak scan (F178)

No date-form literals (`Mon DD YYYY` or `HH:MM:SS`) appear in plain or XOR-C4 anywhere in the 10.5 MB file. Static initializers (`.CRT$XCU` 3,721 slots from earlier forks) do NOT carry `__DATE__`/`__TIME__` macro leaks.

```
Plain ASCII __DATE__ leaks: 0
XOR-C4 __DATE__ leaks     : 0
Plain HH:MM:SS: 0
XOR-C4 HH:MM:SS: 0
```

## 9. POGO/WARBIRD cross-check (F178)

6 standard MSVC sections. **No custom POGO section** (`.pogpgi`, `.pogpgo`) — POGO data embedded in the small 852-byte debug blob at RVA `0x49FC04` instead. **No WARBIRD/Enigma section** (`.themida`, `.vmp0`). Confirms F09's "not Enigma-packed" finding.

## 10. MASM presence (F241)

Rich header pid=259 (`MASM`) appears twice: build 33521 ×1 obj, build 35721 ×6 objs. Small corpus — consistent with:
- PEB walker thunk prologues (F152)
- FNV-1a hash resolver micro-ops
- The handful of inline `0F 05` syscall stubs reported in prior posture work

## 11. Posture diff — Potassium.dll vs Real inner/outer (F20)

### 11a. Top-level posture

| Row                     | Potassium.dll           | Real inner                 | Real outer                 | Potassium=?=Real-inner |
| ----------------------- | ----------------------- | -------------------------- | -------------------------- | ----- |
| File size               | 10,548,736              | 10,337,808                 | 17,277,440                 | close (2% delta) |
| PE type                 | DLL (char `0x2022`)     | EXE (char `0x22`)          | EXE (char `0x22`)          | **differ** (dll vs exe) |
| Subsystem               | `2` (GUI)               | `3` (CUI)                  | `2` (GUI)                  | differ |
| Machine                 | `0x8664` x64            | `0x8664` x64               | `0x8664` x64               | match |
| ImageBase               | `0x180000000` (dll)     | `0x140000000` (exe)        | `0x140000000` (exe)        | differ (dll vs exe) |
| SizeOfImage             | `0x523000` (5.14 MB)    | `0x197b000` (25.5 MB)      | `0x1080000` (16.5 MB)      | **differ** — Real inner reserves 5x larger virtual |
| SizeOfCode              | `0x3e9e00` (3.84 MB)    | `0xb4400` (0.72 MB)        | `0x870c00` (8.42 MB)       | **differ** — Potassium 5x more at-rest .text than Real inner |
| SizeOfHeaders           | `0x400`                 | `0x400`                    | `0x400`                    | match |
| NumberOfSections        | **6**                   | **13**                     | 6                          | **differ** (Potassium standard 6 vs Real inner 13 multi-stage) |
| TimeDateStamp           | `0x6af4f379`            | `0x6b026299`               | `0x6afb3dde`               | same era (2026 builds) |
| DllCharacteristics      | `0x160`                 | `0x8020`                   | `0xc160`                   | differ |
| ↳ decoded               | NX_COMPAT \| DYN_BASE \| HIGH_ENTROPY_VA (**no CFG**) | HIGH_ENTROPY_VA \| TERMINAL_SERVER_AWARE (**no CFG, no NX bit, no DYN_BASE**) | HIGH_ENTROPY_VA \| DYN_BASE \| NX_COMPAT \| GUARD_CF \| TERMINAL_SERVER_AWARE | both stealth; Real inner strips *more* |
| EntryPoint RVA          | `0x3d7190` (DllMain thunk) | `0xfda058` (inside `.boot`) | `0x850670`              | differ |

**Note on 13 sections:** Real inner's 7 unnamed sections (bytes all-zero name) are the classic multi-stage packer layout — code gets copied / decrypted between them during startup. Potassium keeps the plain MSVC 6-section layout and obfuscates in-place instead.

### 11b. Data directory occupancy (16 slots)

| Slot | Name           | Potassium            | Real inner           | Real outer           |
| ---- | -------------- | -------------------- | -------------------- | -------------------- |
| 0    | EXPORT         | `0`                  | `0`                  | `0`                  |
| 1    | IMPORT         | `0x4d982c / 0x21c`   | `0xcd352 / 0x2ec`    | `0x101b88c / 0x2e4`  |
| 2    | RESOURCE       | `0x51b000 / 0xf8`    | `0xcf000 / 0x2c0`    | `0x1067000 / 0xa3f0` |
| 3    | EXCEPTION      | `0x4fa000 / 0x20a84` | `0xf8d178 / 0x1a10`  | `0x1027000 / 0x3fb94`|
| 4    | SECURITY       | `0`                  | `0`                  | `0`                  |
| 5    | BASERELOC      | `0x51c000 / 0x6338`  | `0x197a000 / 0x10`   | `0x1072000 / 0xdf60` |
| 6    | DEBUG          | `0x48eac0 / 0x38`    | `0`                  | `0xfff4b0 / 0x54`    |
| 7    | ARCHITECTURE   | `0`                  | `0`                  | `0`                  |
| 8    | GLOBALPTR      | `0`                  | `0`                  | `0`                  |
| 9    | TLS            | `0x48eb00 / 0x28`    | `0xce208 / 0x28`     | `0xfff680 / 0x28`    |
| 10   | LOAD_CONFIG    | `0x48e980 / 0x140`   | **`0`**              | `0xfff370 / 0x140`   |
| 11   | BOUND_IMPORT   | `0`                  | `0`                  | `0`                  |
| 12   | IAT            | `0x3eb000 / 0xff0`   | **`0`**              | `0x872000 / 0x1288`  |
| 13   | DELAY_IMPORT   | `0`                  | `0`                  | `0`                  |
| 14   | COM_DESCRIPTOR | `0`                  | `0`                  | `0`                  |
| 15   | RESERVED       | `0`                  | `0`                  | `0`                  |

Occupancy counts:
- Potassium: 7 slots non-zero (IMPORT, RSRC, EXCEPTION, BASERELOC, DEBUG, TLS, LOAD_CONFIG, IAT)
- Real inner: 5 slots non-zero (IMPORT, RSRC, EXCEPTION, BASERELOC, TLS)
- Real outer: 8 slots non-zero (adds LOAD_CONFIG, IAT, DEBUG)

**Potassium still carries LOAD_CONFIG, DEBUG, and IAT as declared PE dirs; Real inner publishes none of those three.** Real inner is **more aggressive** at dropping optional directories. (Potassium's LoadConfig/TLS/Debug fields are **XOR-C4 obfuscated** so the PE loader skips them — see §6.)

### 11c. Sections — entropy + first-100 SHA256

#### Potassium.dll (6 sections)

| Name    | VA       | VSize    | Raw off   | Raw size  | RWX  | Entropy | first100 SHA256 |
| ------- | -------- | -------- | --------- | --------- | ---- | ------- | --------------- |
| .text   | 0x1000   | 0x3e9c41 | 0x400     | 0x3e9e00  | XR   | 6.483   | `e8dca8ea87be13a585823df39a8be54a3c3d6fdf710ad8707e0e4c7453de8b70` |
| .rdata  | 0x3eb000 | 0xf2748  | 0x3ea200  | 0xf2800   | R    | 6.353   | `76261eff66bbffeacbfb56c18bd2f91a6135d527f87c5773723d9d8af32c5d20` |
| .data   | 0x4de000 | 0x1b0e8  | 0x4dca00  | 0xba00    | RW   | 4.770   | `1bf5e8a946131287ea5ba7ec4dd89bd38e2d7243b957f29b3b4ad224a12e871b` |
| .pdata  | 0x4fa000 | 0x20a84  | 0x4e8400  | 0x20c00   | R    | 6.383   | `51497740c02ad38f3bd882ebbc3c4f5155112d8375216b4227d6940449b80e43` |
| .rsrc   | 0x51b000 | 0xf8     | 0x509000  | 0x200     | R    | 2.531   | `85614f0c7cbd73d83a00a0b02379025f6ac0d83cead798d2ec6efe74cc5a5524` |
| .reloc  | 0x51c000 | 0x6338   | 0x509200  | 0x6400    | R    | 5.448   | `f01f44389322c90074445a8fec2d94dcc6ecbbb378d989afc05afa5e05853593` |

- **Zero RWX sections**. Zero W+X intersection.
- Standard MSVC-looking layout. `.text` entropy 6.48 is medium.
- No .tls section — TLS is injected via the data directory only (rva `0x48eb00`), inside `.rdata`.

#### Real inner (13 sections)

| Idx | Name       | VA         | VSize    | Raw off   | Raw size  | RWX  | Entropy | first100 SHA256 |
| --- | ---------- | ---------- | -------- | --------- | --------- | ---- | ------- | --------------- |
| 0   | (blank)    | 0x1000     | 0xb43c6  | 0x400     | 0x34800   | XR   | **7.983** | `8efdaa7244005eef441f8db4318dde5f8932a65ab5e403b8f579b1ad58590a52` |
| 1   | (blank)    | 0xb6000    | 0x104dc  | 0x34c00   | 0x5200    | R    | 7.923   | `555ea6880e377256c2736b7351f878f5e2a0e27a1c94a548d47a806234d877ec` |
| 2   | (blank)    | 0xc7000    | 0xc90    | 0x39e00   | 0x400     | RW   | 7.673   | `8842338a28843183f2dcd264320cc74c7c1742eb0b47aff6481cbe334a0a72d4` |
| 3   | (blank)    | 0xc8000    | 0x18fc   | 0x3a200   | 0x1000    | R    | 7.248   | `dca1a8a28e5e18222e96694b1818d7d01355a694041f2ef1fa93597a003bb53b` |
| 4   | (blank)    | 0xca000    | 0x1f1    | 0x3b200   | 0x200     | RW   | 0.366   | `34afe8494a775169ef8b51dbacb7d6be5b1e3786dcf57adb3727aebcbe31fab2` |
| 5   | (blank)    | 0xcb000    | 0x2c8    | 0x3b400   | 0x200     | R    | 6.000   | `86771131540fe6404d8584e2c64c689ec39398aa5f2ae2202bb17f515e79dd1b` |
| 6   | (blank)    | 0xcc000    | 0xfc     | 0x3b600   | 0x200     | R    | 4.119   | `9ff8f5ef1ee0e5df7cd60af485757c1de8dc80b00eb79d3778a7f84b91179e32` |
| 7   | .idata     | 0xcd000    | 0x1000   | 0x3b800   | 0x800     | RW   | 3.571   | `6ec7b5a66ea33d926475284bf1d4b876d8484b0615123c5ee7b33ff0d3b44525` |
| 8   | .tls       | 0xce000    | 0x1000   | 0x3c000   | 0x400     | RW (**0xc0000000**, no X) | 0.245 | `fadc42dcde01e3c7c0e6ac357c027a1669259c58d35cbf5c5cdc1bcc542f4cea` |
| 9   | .rsrc      | 0xcf000    | 0x1000   | 0x3c400   | 0x400     | R    | 4.109   | `28cf0a3f2756eca8b5a162caf650d177e28def49b9dab7e86d3534ce229e838e` |
| 10  | **.real**  | 0xd0000    | 0xf0a000 | 0x3c800   | **0x0**   | **XRW** (`0xe0000060`) | 0.000 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` (zero-byte) |
| 11  | .boot      | 0xfda000   | 0x99f600 | 0x3c800   | 0x99f600  | XR (0x60000060) | 7.965 | `f3aed42808824c405279e0c6f5a6d1c0604be34d783e3eeaeb9754c73549e62d` |
| 12  | .reloc     | 0x197a000  | 0x1000   | 0x9dbe00  | 0x10      | R (not disc flagged) | 2.649 | `75e13e2e3c429a52a77f73777effe33338d5eecda68428bf31f63c4e3d8d189f` |

- **Real inner HAS a RWX section**: `.real` with characteristics `0xe0000060` = INITIALIZED_DATA | CODE | EXECUTE | READ | WRITE. **Raw size = 0** — section is reserved virtual space only; packer fills it at runtime and the on-disk YARA scan sees nothing there.
- **Entropy fingerprint**: 7 of first 8 sections run entropy 7.2 – 7.98 — near-random, packed. `.boot` (big payload) is 7.965. Classic "obviously packed" signature on-disk. Potassium hides this: its .text entropy is 6.48 which looks like ordinary compiled code.
- **No section is named `.text`**. Entry section is blank-named — strong packer tell.

#### Real outer (6 sections)

| Name    | VA         | VSize    | Raw off   | Raw size  | RWX  | Entropy | first100 SHA256 |
| ------- | ---------- | -------- | --------- | --------- | ---- | ------- | --------------- |
| .text   | 0x1000     | 0x870b20 | 0x400     | 0x870c00  | XR   | 6.252   | `da5a29d4ce23eb2f23bc0c8e7b09572fbd488b3725153aaec16f8c890688ee8d` |
| .rdata  | 0x872000   | 0x7ad90e | 0x871000  | 0x7ada00  | R    | 7.688   | `92f5978bca8da8ae9ffc978b5eec70d973ac13056c1684d8f0da4d9ed8a0fae5` |
| .data   | 0x1020000  | 0x6368   | 0x101ea00 | 0x3800    | RW   | 2.508   | `f55333d89b13ce20b969ead8a5a6d53e2576961e6a6eac01c97cd238ce2c3017` |
| .pdata  | 0x1027000  | 0x3fb94  | 0x1022200 | 0x3fc00   | R    | 6.116   | `f5a25104a55ccedbad644ddb9776d4ffee1c5a3d6da4e954983d0a42f04e61d7` |
| .rsrc   | 0x1067000  | 0xa3f0   | 0x1061e00 | 0xa400    | R    | 7.891   | `828576785063deb1de16810b8048a4400799cf431665be0796c80c07b67b33d3` |
| .reloc  | 0x1072000  | 0xdf60   | 0x106c200 | 0xe000    | R    | 5.47    | `04bebd122c1ab8cecd87e2520eb91a58deb1ca22c44f127e37b433b746972026` |

Real outer looks like straight Tauri/Electron-ish WebView2 shell: normal 6-section MSVC layout, .rdata entropy 7.69 (embedded resources / compressed strings), CFG enabled, 557 imports. **Not stealth** — plainly signed GUI launcher.

### 11d. Imports — DLL and API count

| Row                 | Potassium            | Real inner                                   | Real outer |
| ------------------- | -------------------- | -------------------------------------------- | ---------- |
| Import DLL count    | **0** parseable      | **20**                                       | **36**     |
| Import API count    | **0** parseable      | **20** (exactly 1 per DLL)                  | **557**    |
| Imphash             | **empty**            | `5700b5d0d54fcb27c92074b966b8db4a`           | `918d37a70e351619419fd396a5a7599c` |

Potassium parseability note: pefile returns zero imports because the `Name` RVA inside each IMPORT descriptor (at raw file offset `0x4d882c`) is nulled on disk; the descriptor count itself is non-zero. See the posture-ground-truth doc and F01's PE-structure deliverable for the XOR-C4 trick. Hyperion YARA scanning via standard PE import parsing sees no plaintext API names in Potassium, and the imphash is unfingerprintable — that's the whole point.

Real inner API list (raw bytes read this session):

```
kernel32.dll          : GetModuleHandleA
ADVAPI32.dll          : AdjustTokenPrivileges
MSVCP140.dll          : ??0?$basic_streambuf@...
VERSION.dll           : GetFileVersionInfoA
WININET.dll           : InternetTimeToSystemTimeW
bcrypt.dll            : BCryptCloseAlgorithmProvider
ncrypt.dll            : NCryptCreatePersistedKey
CRYPT32.dll           : CryptBinaryToStringA
WINHTTP.dll           : WinHttpCloseHandle
IPHLPAPI.DLL          : FreeMibTable
VCRUNTIME140.dll      : _CxxThrowException
api-ms-win-crt-stdio       : __p__commode
api-ms-win-crt-runtime     : __p___argc
api-ms-win-crt-filesystem  : _lock_file
api-ms-win-crt-string      : _stricmp
api-ms-win-crt-time        : _time64
api-ms-win-crt-heap        : _callnewh
api-ms-win-crt-convert     : strtol
api-ms-win-crt-math        : __setusermatherr
api-ms-win-crt-locale      : _configthreadlocale
```

Classic **1-API-per-DLL discipline** — packer resolves every other API at runtime from a packed table. Static IAT looks like an innocent app using 20 standard DLLs for one function each. Imphash is garbage because the single-API-per-DLL pattern maps to almost no real-world app.

Real outer's 557 APIs (user32 × 145, kernel32 × 129, crypt32 × 15, ws2_32 × 21, gdi32 × 14, …) — ordinary Tauri-ish GUI launcher with full IAT; no stealth.

### 11e. LoadConfig / SecurityCookie / Guard flags cross-binary

| Row                      | Potassium                          | Real inner       | Real outer       |
| ------------------------ | ---------------------------------- | ---------------- | ---------------- |
| LoadConfig dir present   | yes (rva `0x48e980`, size `0x140`) | **no**           | yes              |
| SecurityCookie ptr field | `0xc4c4c4c544892804`               | n/a              | `0x141022700`    |
| GuardFlags field         | `0xc4c4c5c4`                       | n/a              | `0x10017500`     |
| DllCharacteristics CFG bit (`0x4000`) | **off**               | **off**          | **on**           |

Potassium's SecurityCookie pointer field reads as `0xc4c4c4c544892804` — the XOR-C4 obfuscation signature. Every byte XOR 0xC4 gives the real field layout; the Windows loader is handed garbage until the TLS callback or an early procedure decrypts the dir in-place. Real inner just drops LoadConfig entirely — cleaner, but no plausibility shell.

Real outer has LoadConfig populated normally (GuardFlags 0x10017500 = CF_INSTRUMENTED | CF_FUNCTION_TABLE_PRESENT | CF_EXPORT_SUPPRESSION_INFO_PRESENT | CFG_LONGJUMP_TABLE_PRESENT | STRICT_HANDLE_CHECKS). Classic non-stealth production binary.

### 11f. Rich header cross-binary

Real inner Rich header: **empty** — the packer stripped it. One more stealth tell on Real's side; Potassium kept the Rich header but obfuscated everything else.

Real outer Rich:
```
0x1018b89 ×2     0x937809  ×16    0x1038b89 ×10    0x1048b89 ×14    0x1058b89 ×48
0x10175c7 ×6     0x1018179 ×7     0x1048d9c ×12    0x10000   ×569   0x1058d9c ×50
0x0       ×83    0xff8d9c  ×1     0x1028d9c ×1
```

Both Potassium and Real outer show VS 2022-era toolchain signatures (0x937809 = `[ASM] VS 2022 v17.*`; 0x1058b89 / 0x1058d9c = `[C++ v19.*]`). Same vendor builds everything; only the loader/runtime is hidden.

### 11g. Summary — Potassium vs Real stealth strategies

Both binaries are stealth loaders on the same Hyperion build; they pick **different tactics**:

| Dimension                         | Potassium approach                            | Real inner approach                               |
| --------------------------------- | --------------------------------------------- | ------------------------------------------------- |
| Section count & names             | Plain 6-section MSVC layout (.text/.rdata/.data/.pdata/.rsrc/.reloc) | 13 sections, 7 blank-named, custom `.real`+`.boot` |
| .text entropy                     | 6.48 (plausible compiled)                      | 7.98 (obviously packed)                           |
| RWX section                       | **none**                                       | `.real` RWX, raw-size 0 (runtime-materialised)    |
| Import directory                  | present, descriptors in place, **Name RVAs nulled** | present, 20 DLLs × 1 API each                 |
| Imphash                           | empty (unfingerprintable)                      | `5700b5d0d54fcb27c92074b966b8db4a` (but lowest-friction pattern) |
| LoadConfig                        | present, **XOR-C4 obfuscated**                | **absent**                                        |
| SecurityCookie / CFG              | present-but-encrypted / CFG off                | absent / CFG off                                  |
| TLS directory                     | present, AddressOfCallBacks XOR-C4            | present, AddressOfCallBacks plain                 |
| DllCharacteristics stealth bits   | NX_COMPAT \| DYNAMIC_BASE \| HIGH_ENTROPY_VA  | HIGH_ENTROPY_VA \| TERMINAL_SERVER_AWARE only     |
| Rich header                       | kept (VS 2022 chain visible)                  | **stripped**                                      |
| Export directory                  | 0 (no EXPORT slot)                            | 0 (no EXPORT slot)                                |
| DllMain / entry style             | bare MSVC `__scrt_dllmain_crt_thunk`          | packer entry inside `.boot`                       |

Core design split:
- **Potassium hides inside plain-MSVC clothing** — the only visible stealth tells are the XOR-C4 LoadConfig/TLS/Debug fields and the missing import-name strings. On a first-pass static scan it reads "boring MSVC compiled DLL".
- **Real inner wears obviously-packed clothing** — 13 sections, blank names, high entropy, .real/.boot custom names, 1-API-per-DLL discipline. Static scanners that flag "generic packer" would still fire on Real inner, but the identifying **content** (strings, imports, VM) is scrubbed.

Both achieve YARA invisibility on this Hyperion build; they just lie to different parts of the scan. For CorvusExec's Potassium-copy pivot, Potassium's "plain-looking + per-byte obfuscation" is the more conservative posture (fewer generic-packer heuristic hits) and the one plan §2 already targets.

**Delta from CorvusExec current state (HEAD `c1c3881`, per MEMORY current-state)**: CorvusExec post-Phase-3 shim sits at 128 primary imports over 2 DLLs (imphash `65efe276`). Potassium: 0 parseable imports. Real inner: 20 imports 1-per-DLL. **CorvusExec's 128/2 pattern is further from both stealth binaries than they are from each other** — Phase-C clone work must drop into Potassium's 0-parseable-imports camp (per plan §2 posture match row "Plaintext IAT strings: 0").

## 12. String-leakage census (F241 + F258 + F284)

### Potassium name — zero hits in any encoding (F241)

Across the full 10.5 MB, with multiple encodings:

| pattern | plain ASCII | UTF-16LE | XOR-C4 (ASCII) | Caesar+5 (ASCII) |
|---|---:|---:|---:|---:|
| `Potassium`          | **0** | **0** | **0** | **0** (`Utyfxxnzr`) |
| `Potassium.dll`      | 0 | 0 | 0 | 0 |
| `potassium.pro`      | 0 | 0 | 0 | 0 |
| `PotassiumUI / PotassiumRT / PotassiumLoader / PotassiumExec` | 0 | 0 | 0 | 0 |
| `C:\…` (abs path)    | 0 | — | — | — |
| `.cpp / .h / .hpp / .cc / .cxx / .rs / .rlib` sources | 0 | — | — | — |
| `Jan|Feb|Mar|…` + year | 0 | — | — | — |
| `HH:MM:SS` | 0 | — | — | — |
| `*.pdb` | 0 | — | — | — |

**The product name NEVER appears in its own DLL binary, in any encoding tried.** No absolute paths, no source filenames, no `__FILE__` / `__DATE__` / `__TIME__` leakage, no PDB basename. Grep for `Potassium` across the file returns nothing — Hyperion's YARA scanner finds no self-identifying string to match on (owner mandate MEMORY #20: invisible to scan = no matching bytes to find).

The `potassium.pro` references captured in earlier forks (F175/F232/F235) all live in **`Potassium.exe` (the Tauri shell)**, not in `Potassium.dll`.

### F258 path-leak scan — paths leak ONLY in XOR-0xC4

Encoding totals:
- ASCII plain: 7,282 strings ≥6 bytes
- UTF-16LE plain: 0 strings ≥6 chars (data region doesn't carry UTF-16 narrative strings; UI strings live in the Tauri shell `Potassium.exe`, not the DLL)
- ASCII after XOR-0xC4: 13,584 strings ≥6 bytes

Plain-ASCII and UTF-16LE extractions had **0 path hits** across every pattern. Decoded XOR-0xC4 bytes expose:

- **mbedTLS 3.6.2 vcpkg source paths × 9 files** — full build-tree root `C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\`.
- **CryptoPP SIMD source paths × 4 files** — `C:\cryptopp\<file>.cpp` (bare install, not under vcpkg).
- **No** developer username, computer name, VS install path, Windows SDK version, PDB filename, toolset `v143` label, `x64-windows-static` triplet string, or `.sln`/`.vcxproj` artifact.
- **Luau, libcurl, ixwebsocket, nlohmann, zstd** paths do not leak.

### F59 vcpkg buildtree leak — per-file byte-cites

Needles tested:

| Label | Pattern (hex) |
|---|---|
| `C:\vcpkg plain` | `43 3a 5c 76 63 70 6b 67` |
| `C:\vcpkg XOR-C4` | `87 fe 98 b2 a7 b4 af a3` |
| `c:\vcpkg plain` | `63 3a 5c 76 63 70 6b 67` |
| `c:\vcpkg XOR-C4` | `a7 fe 98 b2 a7 b4 af a3` |
| `.clean\ plain` | `2e 63 6c 65 61 6e 5c` |
| `.clean\ XOR-C4` | `ea a7 a8 a1 a5 aa 98` |
| `buildtrees plain` | `62 75 69 6c 64 74 72 65 65 73` |
| `buildtrees XOR-C4` | `a6 b1 ad a8 a0 b0 b6 a1 a1 b7` |
| `vcpkg_installed plain` | `76 63 70 6b 67 5f 69 6e 73 74 61 6c 6c 65 64` |
| `vcpkg_installed XOR-C4` | `b2 a7 b4 af a3 9b ad aa b7 b0 a5 a8 a8 a1 a0` |
| `/src/v plain` | `2f 73 72 63 2f 76` |
| `/src/v XOR-C4` | `eb b7 b6 a7 eb b2` |
| `\src\v plain` | `5c 73 72 63 5c 76` |
| `\src\v XOR-C4` | `98 b7 b6 a7 98 b2` |

**Summary:**
- Raw needle hits: **36**
- Unique offsets: **36**
- Unique decoded strings: **9**
- Plain encoding: **0**
- XOR-C4 encoding: **36**
- By section: `.rdata`=36

**Unique mbedTLS paths (4 occurrences each, XOR-C4 in `.rdata`):**

| File | First VA | File off | Length |
|---|---|---|---|
| `C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_client.c` | `0x18042DAE0` | 0x42CEE0 | 76 B |
| `C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_msg.c` | `0x180424C10` | 0x424010 | 73 B |
| `C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_tls.c` | `0x180423BC0` | 0x422FC0 | 73 B |
| `C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_tls12_client.c` | `0x180429A90` | 0x428E90 | 82 B |
| `C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_tls12_server.c` | `0x18042ABE0` | 0x429FE0 | 82 B |
| `C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_tls13_client.c` | `0x18042BE00` | 0x42B200 | 82 B |
| `C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_tls13_generic.c` | `0x18042E520` | 0x42D920 | 83 B |
| `C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_tls13_keys.c` | `0x18042EBE0` | 0x42DFE0 | 80 B |
| `C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_tls13_server.c` | `0x18042CBD0` | 0x42BFD0 | 82 B |

All 9 share the exact root `C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\`.

**Fingerprints revealed:**
- **vcpkg** as the package manager
- Standard install root `C:\vcpkg\` (not `D:\dev\…` or `C:\Users\…\vcpkg`)
- **mbedTLS tag `v3.6.2-bd2f1f8c2f`** — the `bd2f1f8c2f` suffix is the first 10 chars of vcpkg's port-fetch commit hash for mbedtls 3.6.2 (confirms F80/F108/F196's mbedTLS 3.6.2 pin and adds the exact source checkout identity)
- `.clean` suffix = vcpkg's immutable clean-source checkout (normal)
- `library/` subdir = mbedtls' own layout

These are `__FILE__` macro expansions preserved by mbedtls' built-in assert/log macros (`mbedtls_printf("%s:%d: …", __FILE__, __LINE__, …)`). Building mbedtls with `-DMBEDTLS_PLATFORM_FPRINTF_ALT` or `-DMBEDTLS_NO_ERROR_STRINGS` would strip them; Potassium left them in.

### F258 CryptoPP — bare install (XOR-C4 decoded)

| Path | Context |
|---|---|
| `C:\cryptopp\gcm_simd.cpp` | GCM AES-NI path |
| `C:\cryptopp\gf2n_simd.cpp` | Galois-field 2^n SIMD |
| `C:\cryptopp\rijndael_simd.cpp` | AES AES-NI key schedule + rounds (F108) |
| `C:\cryptopp\sha_simd.cpp` | SHA-NI hashing |

CryptoPP built outside vcpkg — at `C:\cryptopp\` directly. Only 4 files leak (the SIMD TUs that use `CRYPTOPP_ASSERT(x && "…")` with `__FILE__`). `gcm_simd.cpp` has a `6` corruption prefix (`6C:\cryptopp\…`) — leading byte landed on a non-printable boundary in the encoded stream and got pulled into the ASCII run.

### What does NOT leak (F258)

Zero hits (plain, UTF-16LE, or XOR-C4):
- `\Luau\` / `\luau-` — Luau's `LUAU_ASSERT` must have been compiled with `LUAU_PLATFORM_ASSERT_NO_FILE` or similar, or Luau source was in-tree not an external lib (no `__FILE__` passthrough)
- `\ixwebsocket-` — stripped
- `\curl-` — libcurl asserts are off (NDEBUG) or stripped
- `\nlohmann-` — header-only, no asserts land
- `\zstd-` / `\zstd\` — stripped
- `\monaco\` — Monaco lives in the outer Tauri binary (F234), not this DLL
- `cargo\registry` / `.rustup` — no Rust in this DLL
- `C:\Users\<name>\` — build machine's developer dir does not leak
- `.pdb` — Debug directory XOR-C4'd per F241, no reconstructed PDB filename
- `.vcxproj` / `.sln` / `MSBuild` — stripped
- Windows SDK version `10.0.xxxxx.0` — stripped
- Toolset `v143` / `x64-windows-static` — stripped (rich header gives toolset version numerically per F241)
- `cl.exe` / `link.exe` — stripped
- Developer `USERNAME` / `COMPUTERNAME` as env-var value — only API references (libcurl's `GetComputerNameA`, SOCKS "Too long username" error strings), not build-leaks

## 13. F284 — DLL vs EXE posture asymmetry

### Headline

**Posture asymmetry.** DLL has **near-zero** Potassium-own identity leaks; outer Potassium.exe **leaks the full Rust dependency graph** and all Potassium-authored module names. OpSec on the C++ runtime side is tight; OpSec on the Rust launcher is porous.

- DLL (both builds): zero Potassium-own source paths, zero PDB name, zero author/email, zero git marker, zero Admin/user homedir, zero CI artefact — Debug/TLS/LoadCfg dirs XOR-C4'd. Only vendor-dep paths leak (mbedTLS v3.6.2-bd2f1f8c2f + CryptoPP + ixwebsocket + nlohmann + github.com), all behind XOR-0xC4 — not visible to naïve `strings`.
- EXE: `Potassium.pdb` plaintext in Debug Directory + at .text offset 0x0174b0cc; VERSIONINFO leaks `CompanyName=pot`, `FileDescription=Potassium`, `FileVersion=1.8.0`, `ProductName=Potassium`, `ProductVersion=1.8.0`; **126+ Potassium-authored `src\*.rs` module paths plaintext**; full Rust crate+version pins plaintext for every dependency.

### 13a. DLL build-leak audit (F284) — both builds identical posture

| Category | Plain | UTF-16LE | XOR-0xC4 | Caesar+5 | Verdict |
|---|---|---|---|---|---|
| Win C:\ / D:\ src paths | 0 | 0 | — (see vcpkg) | 0 | Clean |
| Unix /home/, /mnt/ | 0 | 0 | 0 | 0 | Clean |
| `Admin` / `DESKTOP-*` / `WIN-*` | 0 | 0 | 0 | 0 | Clean |
| `potassium` token (case-insens) | 0 | 0 | 0 | 0 | **Zero Potassium string anywhere** (confirms F241) |
| `.vcxproj` / `.sln` / `x64\Release\` | 0 | 0 | 0 | 0 | Clean |
| `.git` / `refs/heads/` / commit SHA | 0 | 0 | 0 | 0 | Clean |
| `.pdb` name | 0 | 0 | 0 | 0 | Debug Dir XOR-C4'd, no stub |
| Author / email | 0 | 0 | 0 | 0 | Clean |
| Rust panic metadata | 0 | 0 | 0 | 0 | No Rust code in DLL |
| License fragment | 0 | 0 | 0 | 0 | Clean |
| VS project hints | 0 | 0 | 0 | 0 | Clean |
| vcpkg_bt (mbedTLS only) | 0 | 0 | **1** | 0 | F258 reconfirm |
| CryptoPP x86_64 paths | 0 | 0 | **confirmed** | 0 | F258 reconfirm |
| ixwebsocket literal | 0 | 0 | 1 | 0 | Vendor name hidden |
| nlohmann literal | **1 plain** | 0 | 0 | 0 | Only vendor plaintext — namespace token, not a path |
| github.com literal | 0 | 0 | 1 | 0 | Hidden |

#### Debug Directory status (F284)

Both DLL builds: `pefile.DIRECTORY_ENTRY_DEBUG` present but `type` and `size` both read as `0xC4C4XXXX` candy-striped — Debug Directory itself XOR-C4'd. No parseable PDB entry or RSDS signature. Matches F241 §Debug dir corruption claim.

#### DLL verdict

Potassium's C++ runtime DLL is a **good OpSec reference** for Phase C:
- No `__FILE__` strings for Potassium-own TUs survive the XOR-C4 post-link pass
- PDB path scrubbed via Debug Directory XOR-C4
- VERSIONINFO absent (no `.rsrc` version strings)
- No author/email/git/user-homedir anywhere
- Vendor paths (mbedTLS/CryptoPP/ixws) leak only in XOR-C4 — survives `strings` but visible to byte-scan

Only exception: `nlohmann` namespace token plaintext (needed for C++ exception RTTI mangling via `?AV*@nlohmann@@`). Can be hidden by renamespacing the vendored copy.

### 13b. EXE build-leak audit (F284) — outer Potassium.exe 28.5MB

#### VERSIONINFO (plaintext in .rsrc)

| Field | Value |
|---|---|
| CompanyName | `pot` |
| FileDescription | `Potassium` |
| FileVersion | `1.8.0` |
| ProductName | `Potassium` |
| ProductVersion | `1.8.0` |

#### PDB stub

- Debug Directory present, **not** XOR-C4'd
- PDB name: `Potassium.pdb` (plaintext in PE Debug entry + at .text offset `0x0174b0cc`)
- No absolute PDB path (OpSec: path stripped, bare filename survives — residual leak from `/PDBALTPATH:%_PDB%`)

#### Dependency version pins (all plaintext in panic metadata)

| Crate | Version | Occurrences |
|---|---|---|
| `rmcp` | 2.2.0 | 102 |
| `tauri` | 2.11.2 | 53 |
| `wry` | 0.55.1, 2.11.2 | 10 |
| `tokio` | 1.52.3 | 137 |
| `axum` | 0.8.9 | 20 |
| `reqwest` | 0.12.28 | 21 |
| `serde` | 1.0.228 | 1 |
| `serde_json` | 1.0.150 | 13 |
| `chrono` | 0.4.45 | — |
| `regex` | 1.12.3 | — |
| `url` | 2.5.8 | — |
| `anyhow` | 1.0.102 | — |
| `hyper` | 1.10.1 | — |
| `http` | 1.4.1 | — |
| `tungstenite` | 0.29.0 | — |
| `tokio-tungstenite` | 0.29.0 | — |
| `uuid` | 1.23.2 | — |
| `windows` (windows-rs) | 0.61.3 | — |
| `once_cell` | 1.21.4 | — |

**582 total crate-version paths** resolved. Full `Cargo.lock` reconstructible from this.

#### Rustc build fingerprint

- rustc commit SHA: `4a4ef493e3a1488c6e321570238084b38948f6db` (77 occurrences across `rustc/<SHA>/library/...` paths — rustc nightly checkout hash)

#### Potassium-own Rust module list (plaintext `src\*.rs` in panic metadata)

11 Potassium-authored module names identified (not vendor-dep crates):

| Path | Purpose (inferred) |
|---|---|
| `src\lib.rs` | crate root |
| `src\app.rs` + `src\app\plugin.rs` | Tauri app shell |
| `src\commands.rs` | 34 Tauri commands registry |
| `src\config.rs` | runtime config |
| `src\context.rs` | shared app state |
| `src\chat.rs` | LLM chat glue (chat.potassium.pro) |
| `src\compat.rs` | compat shim |
| `src\compress.rs` | compress helper |
| `src\conn.rs` / `src\connect.rs` / `src\connector.rs` | network / ixws client |
| `src\connect.rs` | socket layer |
| `src\decompiler.rs` | Decompiler.exe RPC |
| `src\document.rs` | Monaco editor state |
| `src\error.rs` | error enum |
| `src\event\plugin.rs` / `src\event\listener.rs` | Tauri event bus |
| `src\files.rs` | file manifest / files.potassium.pro |
| `src\headers.rs` | HTTP headers |
| `src\injector.rs` | **injection vector** (F292 found LoadLibrary+GetProcAddress for dynamic resolve) |
| `src\map.rs` | **manual mapper** candidate |
| `src\mcp.rs` + `src\handler\server\router\tool.rs` | rmcp Streamable HTTP server + tool router (F175+F226+F230+F272) |
| `src\plugin.rs` | plugin surface |
| `src\singleton.rs` | `ROBLOX_singletonEvent` hold (F292) |
| `src\string.rs` | string helper |
| `src\ws.rs` | ixws loopback IPC (F175) |

#### Public references (upstream source trees)

| GitHub repo | Purpose |
|---|---|
| `github.com/luau-lang/luau` | upstream Luau |
| `github.com/modelcontextprotocol/modelcontextprotocol` | MCP spec compliance |
| `github.com/tauri-apps/muda` | Tauri menu library |
| `github.com/tauri-apps/tauri` | Tauri shell |
| `github.com/tauri-apps/wry` | Tauri webview wrapper |
| `github.com/whatwg/html` | HTML spec reference (from `html5ever`?) |

#### Backend endpoints (F235/F175 cluster)

| Host | Purpose |
|---|---|
| `api.potassium.*` | Login / 2FA / OTP |
| `files.potassium.*` | Manifest + binary distribution |
| `telemetry.potassium.*` | RE-event telemetry |
| `chat.potassium.*` | LLM chat endpoint |

#### What EXE does NOT leak

| Category | Status |
|---|---|
| CI runner path (`/a/_work/...`) | **Zero** — no GitHub Actions / Jenkins trace |
| User homedir (`C:\Users\<name>\`) | **Zero** — build scrubbed `HOMEDIR` paths |
| `runneradmin` | Zero |
| Cargo.toml metadata (`[package]` / `authors = [...]`) | Zero |
| Admin / DESKTOP-* / WIN-* host | Zero |
| Developer email | Zero |
| Cargo registry index path | Zero |
| Rust `.cargo/config.toml` content | Zero |
| Git commit SHA (Potassium's own) | Zero |
| `.sln` / `.vcxproj` | Zero |

#### ML-tokenizer artefact (incidental)

String `webkitclaimedJusticechaptervictimsThomas` at `.rdata` region — looks like a concatenated-wordlist artefact from an embedded ML tokenizer (likely from a text-classification dependency or Monaco autocomplete bundle). Not a build leak; benign.

#### Competitor-reference

String `Real` appears 11x in plaintext. Likely false-positive inside larger English words (not a reference to competitor "Real" executor). Needs re-verification if used downstream.

### 13c. Non-findings across all three binaries (F284)

Explicitly checked and not present:
- `CorvusExec` / `corvus_exec` / `CorvusVault` — zero cross-contamination with our project
- `Madium` / `Volcano` / `Zynova` / `RbxStu` — zero competitor-name residue (except "Real" as English-word false-positive 11x)
- Author @email — zero
- User's Windows username — zero
- Any absolute `.cargo\registry\src\...` path — zero (scrubbed)
- `anthropic` / `mcp` references in a sensitive context — only generic MCP spec refs, no API keys / credentials / claude references beyond the token literal `claude`

## 14. G4 — BUILD-A (Nov 12) vs BUILD-B (Nov 29)

Scope: where the +33,280 byte growth lands, RUNTIME_FUNCTION and RTTI deltas, string deltas. Method: pefile 2024.8.26 (Python 3.12.10) on the raw files, plus REA `open_binary` / `inspect_pe_imports` on A.

### Binaries

| | BUILD-A | BUILD-B |
|---|---|---|
| Path | `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll` | `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\bin\Potassium.dll` |
| File size | 10,548,736 | 10,582,016 (+33,280) |
| SHA256 | `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233` | `2f7e7a1ca9642aab078be25a04d93fd527fef2310c8f9417863b88e96d2ac0a5` |
| Mtime | Nov 12 18:26 | Nov 29 08:41 |
| ImageBase | 0x180000000 | 0x180000000 |

### Per-section size delta (B - A)

| Section | VSize A | VSize B | dVSize | RawSize A | RawSize B | dRaw | VA A | VA B |
|---|---|---|---|---|---|---|---|---|
| .text | 4,103,233 | 4,131,425 | **+28,192** | 4,103,680 | 4,131,840 | **+28,160** | 0x1000 | 0x1000 |
| .rdata | 993,096 | 997,430 | +4,334 | 993,280 | 997,888 | +4,608 | 0x3eb000 | 0x3f2000 |
| .data | 110,824 | 110,744 | -80 | 47,616 | 47,616 | 0 | 0x4de000 | 0x4e6000 |
| .pdata | 133,764 | 134,580 | +816 | 134,144 | 134,656 | +512 | 0x4fa000 | 0x502000 |
| .rsrc | 248 | 248 | 0 | 512 | 512 | 0 | 0x51b000 | 0x523000 |
| .reloc | 25,400 | 25,352 | -48 | 25,600 | 25,600 | 0 | 0x51c000 | 0x524000 |

Raw-size growth sums to 28,160 + 4,608 + 512 = 33,280 → matches file-size delta exactly. **Growth location:** `.text` carries 85% of the raw growth, `.rdata` 14%, `.pdata` 2%. `.data`, `.rsrc`, `.reloc` do not grow on disk.

### RUNTIME_FUNCTION (.pdata) delta

- A: 11,147 entries. B: 11,215 entries. **Net +68.**
- Summed function body bytes (end - begin): A 3,869,880, B 3,897,069, delta +27,189.
- Begin-RVA set diff: 10,916 begins in B not present in A, 10,848 begins in A not in B. **Almost every begin shifted** → this diff is not a real procedure-level diff. First divergence near B `0xbf10` vs A `0xbf30`. Something was inserted or resized before that point, and every later function moved. Naive RVA matching cannot tell new procedures from moved ones.
- 299 begins match in both builds but have a different end or unwind record.
- **Not done in this scope:** per-procedure content matching (hash bodies, align by content). That is the step that would name the new procedures and their contexts.

### RTTI TypeDescriptor count

- The task premise (TD vftable `0x180435B78` identical across builds) is **false for B**.
- A: `0x180435B78` appears as a pointer value 472 times in `.data`.
- B: the same vftable is at `0x18043CB58` and appears 471 times in `.data`.
- The vftable moved by 0x6FE0 in B. `.rdata` shifted by 0x7000 but the table did not move by the same amount, so the vftable content is not identical in layout. Not decoded further.
- Net TD count: A 472, B 471 (-1). This is the reference-count proxy, not a full TD walk.
- Library-family names: not diffed. The `.?AVtype_info@@` name string was not located in either build by a plain byte search, so the Caesar+5 name-table step is **not completed**.

### String and blob growth

- ASCII runs ≥ 8 bytes in `.rdata`: A 120, B 115. String set is essentially unchanged. Noise differences are non-text byte runs the regex picked up.
- XOR-C4 blobs: not counted or decoded in this scope.
- Growth location is confirmed (`.text` and `.rdata`). Content of the growth is **not decoded in this scope**.

### REA status

- A: `open_binary` OK (SHA matches). `inspect_pe_imports` failed at default `max_dlls=256` (257 descriptors). Retry with 4096 produced a 399 KB result saved to the tool-results directory, not parsed further.
- A: `list_segments` OK (Ghidra 12.1.4): `.text` 0x180001000-0x1803eae00, `.rdata` 0x1803eb000-0x1804dd800, `.data` 0x1804de000-0x1804f90e8, `.pdata` 0x1804fa000-0x18051ac00, `.reloc` 0x18051c000-0x180522400.
- B: `open_binary` OK. `list_segments` failed with `provider_timeout` and the error exceeded the 10 MiB response budget. `list_procedures` returned `target_unavailable`. REA is not usable on B in this environment. Both REA sessions were closed.

### Recommendation

Target **BUILD-B (Nov 29)** for Phase C. It is the newer posture. Carries the +68 RUNTIME_FUNCTION entries and the +28 KB `.text` growth, and its `.rdata` layout is the one that matches the current build. Before committing to B, do the per-procedure content diff and the XOR-C4 blob decode. Neither was done here. **Growth location is known, growth content is not.**

### G4 summary

`.text` grew most: +28,192 VSize / +28,160 raw bytes (+68 RUNTIME_FUNCTION entries), with `.rdata` +4,608 raw second.

## 15. Phase C recommendations — golden-truth target

### For runtime.dll (C++) — F241 / F284 / F178 / F258 / F59

| property | Potassium.dll value | Phase C target |
|---|---|---|
| ImageBase | `0x180000000` | match (default x64 DLL) |
| SizeOfImage | `0x523000` (≈5.1 MB) | accept growth; cap at same OOM |
| Section count | 6 (`.text/.rdata/.data/.pdata/.rsrc/.reloc`) | same six, no exotic names |
| Export count | **0** | **0** — no `.def`, no `/EXPORT:` |
| CheckSum | 0 | 0 (don't `/RELEASE`) |
| DllCharacteristics | `0x0160` (HIGH_ENTROPY\|DYNAMIC_BASE\|NX_COMPAT) | match exactly (no CFG bit) |
| MinOS / MinSubsystem | 6.0 / 6.0 | match |
| Subsystem | 2 (GUI) | match (even though DllMain) |
| `Linker version` field | 14.51 | fine — our link.exe will stamp its own, any recent VS is OK |
| Rich header | multi-toolset VS2022 17.9/17.10/17.12/17.14/17.15 | our matching pass can use any VS2022 toolset |
| TimeDateStamp | `0x6af4f379` (2026-11-11) | DO NOT copy; let our link.exe stamp our own |
| PDB path | **destroyed** (XOR-C4'd debug dir) | post-link XOR-C4 pass over debug dir |
| VS_VERSION_INFO | **absent** | don't emit StringFileInfo |
| RT_MANIFEST | empty `<assembly>` 0x91B | emit same minimal stub |
| LoadConfig | XOR-C4 encoded after link | post-link XOR-C4 pass |
| TLS directory | XOR-C4 encoded; callbacks LIVE | TLS callbacks fine (ASLR-friendly); XOR-C4 the metadata |
| GuardFlags decoded | `0x100` = CF_INSTRUMENTED only, empty table | compile with `/guard:cf`, link without CFG bit, scrub table |
| SecurityCookie | real VA `0x1804DECC0`, encoded in LC | compile with `/GS`, scrub LoadConfig entry via XOR-C4 |
| String leakage | **zero "Potassium" in any encoding** | **zero "Corvus" in any encoding** — rename or encode every self-ref |
| Absolute paths | **zero** | zero — set `/PDB:NONE` or scrub via XOR-C4 of Debug dir |

#### Vendor library handling (F258)

1. **Compile mbedTLS with `-DNDEBUG -DMBEDTLS_NO_PLATFORM_ENTROPY` + strip asserts** OR run a post-link XOR-C4 pass over `.rdata` that covers the 9 mbedTLS path strings
2. **Patch cryptopp's `rijndael_simd.cpp`/`gcm_simd.cpp`/`gf2n_simd.cpp`/`sha_simd.cpp`** the same way, or compile with `-DCRYPTOPP_ASSERT=NOOP`
3. **Never build under `C:\Users\<name>\...`** — vcpkg at canonical `C:\vcpkg\` leaves a cleaner trail than any dev-home path would
4. **Match Potassium's partial strip** — they left mbedTLS/cryptopp asserts in, so our posture doesn't HAVE to eliminate every `__FILE__`. The XOR-C4 of `.rdata` is sufficient as long as plain extraction returns zero paths
5. **Do NOT ship Luau source paths** — Luau is in-tree in Potassium, confirm the same for CorvusExec (static link from source, no vcpkg port)

Build-leak note: vcpkg presence is a *build-pipeline fingerprint*, not an active IOC — YARA rules against `vcpkg` or `.clean\` would also hit every vcpkg-built release binary on disk, so Hyperion is unlikely to key on it.

### For corvus_external (Rust) — F284 cautionary

**Potassium EXE posture is a cautionary tale**. If corvus_external adopts similar Tauri+rmcp stack, apply build-time hardening the Potassium author did NOT:

1. **Strip panic metadata** — set `panic = "abort"` + `strip = "debuginfo"` in `Cargo.toml` `[profile.release]`. Potassium left `panic_unwind` + `backtrace` on, which emits all `src\*.rs` module paths.
2. **Scrub Rust source paths** — rustc flag `-C strip=symbols` or post-link symbol-strip (strips panic metadata but breaks backtrace).
3. **Omit VERSIONINFO** — Potassium leaked `ProductName=Potassium` and `CompanyName=pot` in VERSIONINFO. Our build should either omit it or use a vendor-neutral name.
4. **Strip PDB name** — `/PDBALTPATH:nul` in MSVC link step, or build without `.pdb` entirely. Potassium left `Potassium.pdb` plaintext.
5. **Omit crate-version-in-panic-path** — rustc default includes crate+version in panic strings (`crate-name-X.Y.Z/src/file.rs`). For OpSec, relink vendored crates without their version suffix in panic metadata. Or vendor and rename.

### Build-host identity hygiene (F284)

Both Potassium builds (DLL Nov-12 / DLL Nov-29 / EXE Nov-29) are **clean on build-host identity**. No author name, email, git commit SHA, user homedir, CI runner path, admin user, or Windows hostname. This is good OpSec — owner/developer identity cannot be derived from the binary.

Our build chain should preserve this: never commit `.vs/`, `.sln` projects, `.vcxproj` with absolute paths; scrub `AssemblyCompany`/`AssemblyProduct` in VERSIONINFO; set `RUSTC_WORKSPACE_WRAPPER` to a path-shortening wrapper; ensure CI never sets `GITHUB_ACTIONS=true` in the build env of release artefacts.

### Post-link scrubs required (merged)

- **POGO/ILTCG budget**: Potassium emits only 852 bytes of PGO data. A naive `/LTCG:PGUPDATE` build will emit more; truncate or target training to minimize.
- **Match debug dir posture**: emit POGO + ILTCG debug entries, XOR-C4 their contents post-link. Drop CODEVIEW (no PDB).
- **Match linker version**: VS2022 17.14+ required. CorvusExec build toolchain already on that tier.
- **Match stripped surface**: no exports, no Authenticode cert, no VERSIONINFO, empty manifest (or no manifest).
- **Add empty RT_MANIFEST stub** identical byte-for-byte to Potassium's (0x91 bytes at `.rsrc`) — else manifest shape creates a YARA-visible delta.

## 16. Cross-fork corrections surfaced

- **Plan §2 "TLS Directory: None"** — wrong. TLS dir exists at RVA `0x48eb00`, size 0x28, XOR-C4 encoded; callbacks table is NON-ZERO at decoded VA `0x1803F3418`. Phase C must emit TLS **and** run the post-link scrub.
- **Plan §2 "CFG metadata: None (CFG=0)"** — partial. GuardFlags decoded = `0x100` (CF_INSTRUMENTED), function table empty. CFG compile-bit WAS on at build time; the linker emitted no table and the DllCharacteristics flag is stripped. Phase C equivalent: compile with `/guard:cf`, link with CFG bit off, optionally XOR-C4 the empty entries.
- **Plan §2 "SecurityCookie: 0"** — wrong. SecurityCookie directory entry holds a real VA `0x1804DECC0` that the LoadConfig XOR-C4 pass encoded to `0xc4c4c4c544892804`. The compile-time GS code still works via direct VA reference. Keep `/GS` on in Phase C.
- **F61 wrong**: "linker 17.11-17.12" — actual MSVC 14.51 = VS2022 17.14-17.15. F120's 17.14 essentially correct.
- **Parent note "PE timestamp 2026-10-19" wrong**: actual = 2026-11-11 23:00:09 UTC.
- F201 "1 empty RT_MANIFEST 0x91 bytes" — **confirmed byte-exact**; full content byte-cited.
- F178 "Potassium build 2026-11-11" — **confirmed**: FileHeader.TimeDateStamp = `0x6af4f379` = 2026-11-11 23:00:09 UTC. Matches.
- F178 "VS2022 17.14-17.15 link.exe 14.51" — **confirmed**: LinkerVersion 14.51, link.exe build 36260 (17.15).
- **Plan §2 "Export count: 0"** — confirmed byte-for-byte (DATA_DIRECTORY[0] va=0, size=0).
- **Plan §2 "DllCharacteristics 0x0160"** — confirmed (DYNAMIC_BASE + NX_COMPAT + HIGH_ENTROPY_VA).
