---
date: 2026-11-30
scope: Potassium.dll — PE header, Rich header, LoadConfig/TLS decode, resource, string-leak census
status: DONE
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
sha1: caa50c803783303b433fe0717e09e2ba2d4af3ff
md5: d2c882f19d8fc4d965dee5f08c2c7c4d
size: 10548736 bytes
---

# F241 — Potassium.dll build metadata, golden-truth record

Every value here is read **this session** via `pefile.PE()` on the disk-resident 10,548,736-byte file; XOR-0xC4 decodes are shown with the raw-on-disk qword followed by the decoded VA.

## (a) Hashes + size

| field | value |
|---|---|
| size | `10,548,736` bytes (confirmed) |
| SHA256 | `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233` |
| SHA1   | `caa50c803783303b433fe0717e09e2ba2d4af3ff` |
| MD5    | `d2c882f19d8fc4d965dee5f08c2c7c4d` |

## (b) PE / FILE / OPTIONAL header

```
Machine:                 0x8664  (IMAGE_FILE_MACHINE_AMD64)
NumberOfSections:        6
TimeDateStamp:           0x6af4f379  = 1794438009  = 2026-11-11 23:00:09 UTC
PointerToSymbolTable:    0
NumberOfSymbols:         0
SizeOfOptionalHeader:    240
Characteristics:         0x2022 (EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE | DLL)

Magic:                   PE32+
LinkerVersion:           14.51   (MSVC `link.exe` 14.51 → VS 2022 17.14/17.15 toolset)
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

Data-directory inventory (* = non-empty):

```
EXPORT            RVA=0            size=0
IMPORT            RVA=0x4d982c     size=0x21c   *
RESOURCE          RVA=0x51b000     size=0xf8    *
EXCEPTION         RVA=0x4fa000     size=0x20a84 *
SECURITY          RVA=0            size=0
BASERELOC         RVA=0x51c000     size=0x6338  *
DEBUG             RVA=0x48eac0     size=0x38    *  (XOR-C4'd, see §d)
COPYRIGHT         0 / 0
GLOBALPTR         0 / 0
TLS               RVA=0x48eb00     size=0x28    *  (XOR-C4'd, see §g)
LOAD_CONFIG       RVA=0x48e980     size=0x140   *  (XOR-C4'd, see §g)
BOUND_IMPORT      0 / 0
IAT               RVA=0x3eb000     size=0xff0   *
DELAY_IMPORT      0 / 0
COM_DESCRIPTOR    0 / 0
```

- Export directory: **0 / 0** — zero exports (matches posture §2 "export count 0").
- No SECURITY / CERTIFICATE directory — DLL is not Authenticode-signed; `bad_cert` is the YARA expectation for Hyperion scan (owner mandate MEMORY #20).
- No DELAY_IMPORT.

## (c) Rich header

Rich header key (XOR): `0x272f3078`. 128 bytes. 14 `@comp.id → count` pairs:

| @comp.id | pid | build | count | best-guess tool |
|---:|---:|---:|---:|---|
| `0x00937809` | 147 | 30729 | 24  | legacy static-lib TU (VS2008/2010 SP1-era `cvtres`/old `linker`) |
| `0x00fd8b89` | 253 | 35721 |  8  | VS2022 ~17.14 `aliasobj` |
| `0x01048b89` | 260 | 35721 |  8  | VS2022 ~17.14 `C` |
| `0x01058b89` | 261 | 35721 | 34  | VS2022 ~17.14 `C++` |
| `0x01038b89` | 259 | 35721 |  6  | VS2022 ~17.14 `MASM` |
| `0x01018b89` | 257 | 35721 |  6  | VS2022 ~17.14 `Import` |
| `0x010487fa` | 260 | 34810 | 215 | VS2022 ~17.12 `C`      (bulk — static libs: libcurl / mbedTLS / CryptoPP / zstd 1.3.1 / nlohmann / ixws) |
| `0x010582f1` | 261 | 33521 | 45  | VS2022 ~17.10 `C++`    (older cryptopp / stl TUs) |
| `0x010382f1` | 259 | 33521 |  1  | VS2022 ~17.10 `MASM`   (single legacy .asm) |
| `0x00010000` |   1 |   0   | 574 | **non-.obj / native import entries** (import table imports) |
| `0x01018179` | 257 | 33145 | 25  | VS2022 ~17.9 `Import` |
| `0x01098da4` | 265 | 36260 | 182 | **final `link.exe` VS2022 ~17.15** (large count = this is the linker build) |
| `0x00ff8da4` | 255 | 36260 | 1   | VS2022 ~17.15 `cvtres` |
| `0x01028da4` | 258 | 36260 | 1   | VS2022 ~17.15 `export-lib` |

Reconciles F61 vs F120 vs F178: this is a **multi-toolset build** — library TUs compiled with 17.9/17.10/17.12, Potassium-own TUs with 17.14, final `link.exe` from 17.15 (build 36260). MSVC CL version in headline = **14.51** (from OptionalHeader.LinkerVersion); Rich header refines this to 17.15 for the linker, 17.14 for the newest C++ TUs.

MASM is present at two eras (17.10 ×1 obj, 17.14 ×6 objs) — small amount of hand-written assembly, consistent with the PEB-walk + FNV-1a resolver thunks (F152).

## (d) Debug directory — XOR-C4 obfuscated, PDB path destroyed

Two `IMAGE_DEBUG_DIRECTORY` entries, both XOR-C4 scrubbed:

```
Entry 1:
  Type:              0xC4C44AC9  → decoded (byte-XOR 0xC4) → 0x0000008E0D  (not a valid DEBUG_TYPE_*)
  TimeDateStamp:     0xae3037bd  → decoded → 0x6af4f379 = 2026-11-11 23:00:09 UTC (matches FileHeader)
  Major/Minor:       50372/50372 (= 0xC4C4/0xC4C4) → 0/0 after XOR
  SizeOfData:        0xc4c4c790  → 0x00000354
  AddressOfRawData:  0xc48d38c0  → 0x00_49_f7_04  (VA ≈ 0x18049F704 inside .data)
  PointerToRawData:  0xc48d2ac0  → 0x00_49_ee_04  (file offset 0x0049EE04)

Entry 2:
  All fields XOR-C4 padding → zero after decode. Empty slot.
```

**PDB path: destroyed.** Decoded entry-1 Type does not equal `IMAGE_DEBUG_TYPE_CODEVIEW` (2) — the entry header itself was rewritten with XOR-C4, so the CodeView `RSDS` record a stock MSVC build emits (containing the full PDB path and GUID) is gone. Attempting to parse the pointed-to bytes at file offset `0x0049EE04` would yield XOR-C4 garbage. **No PDB leak, no source-tree hints, no GUID.**

## (e) Sections (6)

| name | vRVA | vSize | rPtr | rSize | chars | entropy |
|---|---:|---:|---:|---:|---:|---:|
| `.text`  | 0x001000 | 0x3e9c41 | 0x000400 | 0x3e9e00 | `0x60000020` CODE\|EXEC\|READ   | 6.4834 |
| `.rdata` | 0x3eb000 | 0x0f2748 | 0x3ea200 | 0x0f2800 | `0x40000040` INIT_DATA\|READ    | 6.3528 |
| `.data`  | 0x4de000 | 0x01b0e8 | 0x4dca00 | 0x00ba00 | `0xC0000040` INIT_DATA\|R\|W    | 4.7699 |
| `.pdata` | 0x4fa000 | 0x020a84 | 0x4e8400 | 0x020c00 | `0x40000040` INIT_DATA\|READ    | 6.3832 |
| `.rsrc`  | 0x51b000 | 0x0000f8 | 0x509000 | 0x000200 | `0x40000040` INIT_DATA\|READ    | 2.5313 |
| `.reloc` | 0x51c000 | 0x006338 | 0x509200 | 0x006400 | `0x42000040` INIT_DATA\|DISCARD\|READ | 5.4484 |

Notes:
- `.text` entropy 6.48 is normal for MSVC x64 (not packed — a crypter/packer would be ≥7.7).
- `.rdata` entropy 6.35 — slightly elevated because of XOR-C4 encoded pointer tables + Caesar+5 RTTI strings.
- Just 6 sections total — **no custom section names** (no `.enigma1`, no `.vmp0`, no `.textbss`, no `.itext`). Posture matches a vanilla `cl.exe + link.exe` output except for the directory-scrubbing pass.

## (f) LinkerVersion

`OptionalHeader.MajorLinkerVersion.MinorLinkerVersion = 14.51`.

Rich header (§c) narrows this: the actual `link.exe` build is **36260** (pid 265, count 182) — VS 2022 Preview 17.15 era. C++ compiler for Potassium-own TUs is build **35721** = 17.14.

## (g) /GS and /GUARD:CF — compile-ON, LoadConfig scrubbed

`IMAGE_LOAD_CONFIG_DIRECTORY` is **XOR-C4 obfuscated on disk**. Raw qwords and decoded VAs:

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

`IMAGE_TLS_DIRECTORY`, same XOR-C4 pass:

| field | raw disk | decoded VA |
|---|---|---|
| `StartAddressOfRawData`  | `0xc4c4c4c5448d3bbc` | **`0x18049FF78`** |
| `EndAddressOfRawData`    | `0xc4c4c4c5448d3b6c` | **`0x18049FFA8`** (0x30 bytes of raw TLS data) |
| `AddressOfIndex`         | `0xc4c4c4c5448a1e90` | **`0x1804EDA54`** |
| `AddressOfCallBacks`     | `0xc4c4c4c544fbf0dc` | **`0x1803F3418`** (TLS callback table — NON-ZERO) |
| `SizeOfZeroFill`         | `0xc4c4c4c4`         | **0** |
| `Characteristics`        | `0xc484c4c4`         | **`0x00400000`** = `IMAGE_SCN_ALIGN_16BYTES` |

Consequences:

- **/GS compile-ON** (6 prior confirms F28/F52/F62/F71/F179/F187). SecurityCookie storage VA `0x1804DECC0` is reachable by direct `.data` reference in `__security_init_cookie`; the LoadConfig pointer only matters to the Windows loader's cookie randomisation step — XOR-C4 garbage there means the loader skips re-randomising, and GS still works via the compile-time VA.
- **/guard:cf compile-ON** but runtime effectively OFF:
  - `DllCharacteristics` does NOT carry the `GUARD_CF` flag (0x4000), so the loader won't try to patch `GuardCFCheckFunctionPointer`.
  - `GuardCFFunctionTable` is empty (`count=0`).
  - The CFG call thunks the compiler emitted in `.text` still execute, but they reach a check routine that no longer enforces anything — degenerates to an indirect call.
- **TLS callbacks ARE present** (`AddressOfCallBacks = 0x1803F3418` ≠ 0) — table of callback function pointers is live at image load. Plan §2 "No TLS Directory" is wrong; TLS runs at load, the directory is just XOR-C4 encoded so the metadata is not plain-grep-able.

## (h) MASM presence

Rich header pid=259 (`MASM`) appears twice (§c): build 33521 ×1 obj, build 35721 ×6 objs. Small corpus — consistent with:
- PEB walker thunk prologues (F152)
- FNV-1a hash resolver micro-ops
- The handful of inline `0F 05` syscall stubs reported in prior posture work

## (i) VS_VERSION_INFO — intentionally stripped

The only resource is one `RT_MANIFEST` entry:

```
Type:     RT_MANIFEST
Name:     0x2 (ID 2 — the default manifest ID for DLL-embedded manifests)
Lang:     0x409 (en-US)
RVA:      0x51b060
Size:     0x91 (145 bytes)
```

Contents (full):

```xml
<?xml version='1.0' encoding='UTF-8' standalone='yes'?>
<assembly xmlns='urn:schemas-microsoft-com:asm.v1' manifestVersion='1.0'>
</assembly>
```

Empty `<assembly>` — no `<trustInfo>`, no `<compatibility>`, no `<application>`, no `<dependency>`. The DLL carries **no `VS_FIXEDFILEINFO`** and **no `StringFileInfo`** block — so no:
- CompanyName
- FileDescription
- FileVersion
- InternalName
- OriginalFilename
- ProductName
- ProductVersion
- LegalCopyright

A naked DLL with the minimum resource shell. Any properties dialog on this file shows blanks. This is **intentional OPSEC**.

Corrects F201's "1 empty RT_MANIFEST" — confirmed, content byte-cited here in full.

## (j)(k) String-leakage census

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

**The product name NEVER appears in its own DLL binary, in any encoding tried.** No absolute paths, no source filenames, no `__FILE__` / `__DATE__` / `__TIME__` leakage, no PDB basename. A grep for `Potassium` across the file returns nothing — Hyperion's YARA scanner finds no self-identifying string to match on (owner mandate MEMORY #20: invisible to scan = no matching bytes to find).

The `potassium.pro` references captured in earlier forks (F175/F232/F235) all live in **`Potassium.exe` (the Tauri shell)**, not in `Potassium.dll`.

## Golden-truth summary for CorvusExec Phase C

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

## Cross-fork corrections surfaced

- **Plan §2 "TLS Directory: None"** — wrong. TLS dir exists at RVA `0x48eb00`, size 0x28, XOR-C4 encoded; callbacks table is NON-ZERO at decoded VA `0x1803F3418`. Phase C must emit TLS **and** run the post-link scrub.
- **Plan §2 "CFG metadata: None (CFG=0)"** — partial. GuardFlags decoded = `0x100` (CF_INSTRUMENTED), function table empty. CFG compile-bit WAS on at build time; the linker emitted no table and the DllCharacteristics flag is stripped. Phase C equivalent: compile with `/guard:cf`, link with CFG bit off, optionally XOR-C4 the empty entries.
- **Plan §2 "SecurityCookie: 0"** — wrong. SecurityCookie directory entry holds a real VA `0x1804DECC0` that the LoadConfig XOR-C4 pass encoded to `0xc4c4c4c544892804`. The compile-time GS code still works via direct VA reference. Keep `/GS` on in Phase C.
- F201 "1 empty RT_MANIFEST 0x91 bytes" — **confirmed byte-exact**; full content byte-cited here.
- F178 "Potassium build 2026-11-11" — **confirmed**: FileHeader.TimeDateStamp = `0x6af4f379` = 2026-11-11 23:00:09 UTC. Matches.
- F178 "VS2022 17.14-17.15 link.exe 14.51" — **confirmed**: LinkerVersion 14.51, link.exe build 36260 (17.15).

## Fork-boilerplate close

One-shot complete. Binary file read only, no execution, no writes to repo. Report written to:
- FINAL: `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F241-build-metadata.md`
- STATUS: `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F241-build-metadata-STATUS.md`
