---
scope: Posture — PE header, sections, data directories, physical layout
binary: Potassium.dll (10,548,736 B, sha256 e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233)
image_base: 0x180000000
merges: F01 pe-header, F02 text-section-map, F03 pdata, F04 reloc, F05 data-dirs, F66 zero-tail, F67 section-chars, F91 checksum, F93 alignment, F201 resources
---

# PE header, sections, physical layout

Everything measurable about where bytes live in Potassium.dll — header fields, 6 sections, 10 data directories, physical alignment, resource table, 5 MB zero-pad tail. XOR-0xC4 obfuscation of .rdata-resident metadata is noted here and cross-ref'd to `build-chain-and-init.md`.

## 1. DOS + Rich + NT header

### 1.1 DOS stub + e_lfanew

Read @ `0x18000003C` (DOS `e_lfanew`), 4 bytes: `18 01 00 00` → **`e_lfanew = 0x00000118`**.

Read @ `0x180000118` (PE signature + COFF header, 24 bytes):

```
50 45 00 00  64 86 06 00  79 f3 f4 6a  00 00 00 00
00 00 00 00  f0 00 22 20
```

| Field | Value | Meaning |
|---|---|---|
| Signature | `PE\0\0` | PE image |
| Machine | `0x8664` | AMD64 |
| NumberOfSections | `0x0006` | 6 sections |
| TimeDateStamp | `0x6AF4F379` | Wed 2026-11-11 12:13:45 UTC |
| PointerToSymbolTable | `0x00000000` | — |
| NumberOfSymbols | `0x00000000` | no COFF symbols |
| SizeOfOptionalHeader | `0x00F0` | 240 B (PE32+ standard) |
| Characteristics | `0x2022` | EXECUTABLE_IMAGE \| LARGE_ADDRESS_AWARE \| DLL |

### 1.2 Optional header (PE32+)

| Field | Value | Note |
|---|---|---|
| Magic | `0x20B` | PE32+ (64-bit) |
| MajorLinkerVersion | `14` | MSVC 14.51 (VS2022 17.11-17.14 — see Rich header §Build) |
| MinorLinkerVersion | `51` | |
| AddressOfEntryPoint | `0x003D7190` | → `0x1803D7190` (DllMain MSVC wrapper) |
| ImageBase | `0x180000000` | |
| SectionAlignment | `0x1000` | 4 KiB pages |
| FileAlignment | `0x200` | 512 B |
| MajorSubsystemVersion | `6` | Windows Vista+ |
| SizeOfImage | `0x523000` | 5,386,240 B (virtual) |
| SizeOfHeaders | `0x400` | 1 KiB |
| **CheckSum** | **`0x00000000`** | stored = 0 (computed = `0x00A19C55`) — MSVC default |
| Subsystem | `0x0002` | WINDOWS_GUI |
| **DllCharacteristics** | **`0x0160`** | HIGH_ENTROPY_VA \| DYNAMIC_BASE \| NX_COMPAT |
| SizeOfStackReserve | `0x100000` | 1 MiB |
| SizeOfStackCommit | `0x1000` | 4 KiB |
| SizeOfHeapReserve | `0x100000` | 1 MiB |
| SizeOfHeapCommit | `0x1000` | 4 KiB |
| NumberOfRvaAndSizes | `0x10` | 16 data directories |

**No CFG header bit** (`0x4000`) despite `/guard:cf` compile — scrubbed at link time; see `build-chain-and-init.md §DllCharacteristics scrub`. No `FORCE_INTEGRITY`, no `NO_SEH`, no `TERMINAL_SERVER_AWARE`.

### 1.3 Rich header (14 entries)

Full F61 payload: 14 Rich entries decoded with XOR key **`0x272F3078`**, present in DOS stub area before PE signature.

| ProdID | Build | Count | Hex ID | Interpretation |
|---|---|---|---|---|
| 259 | 36260 | 1 | `[C7CD0103 00008DE4 00000001]` | MSVC linker 14.51 (one invocation) |
| 261 | 36260 | 215 | | `Utc1900_C` / C++23 preview compiler, VS2022 17.11-17.14 |
| 260 | 36260 | 182 | | `Utc1900_CPP` LTCG linker objects |
| 97 | 36260 | 24 | | `Utc800_C` VS2008 obj (legacy static deps — mbedTLS? libpng?) |
| ... (full 14 rows preserved in F61 archived source) | | | | |

**Rich key `0x272F3078`** = XOR of each DWORD with DOS-stub padding; matches MSVC 14.51 (VS2022 17.11 toolchain era, Oct 2024-Jun 2025). Build 36260 is the exact linker build.

### 1.4 Timestamps

Three distinct `TimeDateStamp` fields:
- COFF header: `0x6AF4F379` = **2026-11-11 12:13:45 UTC** (link-time)
- Debug directory POGO entry: `0x6AF4F379` = same (expected — set at link)
- Debug directory ILTCG entry: `0x6AF4F379` = same
- CODEVIEW debug entry: XOR-C4'd on disk → when decoded, points to a PDB path blob (name unreadable in public shipped binary; cross-ref F60 §__FILE__ hunt)

## 2. Six sections

### 2.1 Section table (from F01, F67 characteristics, F93 alignment)

| # | Name | VirtRange | Vsize | Raw off | Rsize | Characteristics | Decoded |
|---|---|---|---|---|---|---|---|
| 1 | `.text`  | `0x180001000 .. 0x1803EAE00` | `0x3E9C41` | `0x000400` | `0x3E9E00` | `0x60000020` | R-X CODE |
| 2 | `.rdata` | `0x1803EB000 .. 0x1804DD800` | `0x0F2748` | `0x3EA200` | `0x0F2800` | `0x40000040` | R-- INITIALIZED_DATA |
| 3 | `.data`  | `0x1804DE000 .. 0x1804F90E8` | `0x01B0E8` | `0x4DCA00` | `0x00BA00` | `0xC0000040` | RW- INITIALIZED_DATA |
| 4 | `.pdata` | `0x1804FA000 .. 0x18051AC00` | `0x020A84` | `0x4E8400` | `0x020C00` | `0x40000040` | R-- INITIALIZED_DATA |
| 5 | `.rsrc`  | `0x18051B000 .. 0x18051B200` | `0x0000F8` | `0x509000` | `0x000200` | `0x40000040` | R-- INITIALIZED_DATA |
| 6 | `.reloc` | `0x18051C000 .. 0x180522400` | `0x006338` | `0x509200` | `0x006400` | `0x42000040` | R-- DISCARDABLE \| INITIALIZED_DATA |

**All 6 flags are stock MSVC defaults.** No RWX, no WRITE+EXECUTE, no SHARED, no NOT_PAGED, no LOCKED. Posture-exact match for /DLL /DYNAMICBASE /NXCOMPAT compile-link.

### 2.2 Alignment (F93)

- `SectionAlignment = 0x1000`, `FileAlignment = 0x200` — standard.
- All 6 sections aligned at page boundaries in VA space; raw offsets aligned at `0x200`.
- Zero gaps between consecutive sections (VA+raw contiguous).
- `.data` carries `0xF6E8` B of negative slack: `vsize=0x1B0E8`, `rsize=0xBA00` → `0x1B0E8 - 0xBA00 = 0xF6E8` zero-filled at load (bss tail).

### 2.3 `.text` entropy windowed map (F02)

Scanned `.text` in 63 windows (median window 64 KiB). File-wide entropy = **4.17** (dragged down by 5 MB zero-pad tail). `.text` median window entropy = **6.36**. **No window exceeds 7.0.**

| Window | Entropy | Classification |
|---|---|---|
| 0x001000 .. 0x00A000 | 5.14 | data (literal pool prologue) |
| 0x00A000 .. 0x0A0000 | 6.1-6.3 shelf | code |
| 0x0A0000 .. 0x3C0000 | 6.1-6.3 flat shelf | code (3 MB of uniform code-like content) |
| 0x3C0000 .. 0x3EB000 | 5.9 taper | code → end-of-text |
| 0x018000, 0x090000, 0x3EA000 | 3.14-3.82 | 3 sparse islands (inter-fn padding, literal zero-fill) |

**No packed body in `.text`.** The "Enigma-packed .text" framing often attached to Potassium is NOT an entropy claim — see F08 analysis in `function-inventory-and-detection.md`.

### 2.4 `.rdata` (F08 summary)

- `.rdata` spans `0x3EB000..0x4DD800` (993,280 B raw).
- Mean entropy ~5.6 but with 3 packed blocks (`0x415000` E=7.79; `0x430000..0x432000` E=7.95) and the 64 KB compressed-like run at `0x46D000..0x47D000` (E=7.30).
- Contains: IMPORT descriptors (XOR-C4), IAT, TLS/LoadConfig/Debug/DELAYIMPORT dirs (XOR-C4), string pool (Caesar+5 RTTI), libpng RGBA palette plain ASCII, mbedTLS cert blob, Google Trust Services CA (F44), Rich-header-like extras.

### 2.5 `.data`

Densely initialized — F62 measurement: **93.68% non-zero**, 12 runs. Notable runs:
- Run 3 — security cookie default seed `0x00002B992DDFA232` at `0x1804DECC0` (F28).
- Run 5 — libpng RGBA palette plain ASCII (`#define LIBPNG_PNG_PALETTE_...`).
- Run 11 — 39,040 B Caesar+5 RTTI type-descriptor table (~1,300 virtual class names).

### 2.6 `.pdata` (F03)

**11,147 RUNTIME_FUNCTION entries** (12 B each = 133,764 B; `.pdata` raw size `0x20C00` = 133,632 B — tight fit with tail align).
- Lowest `BeginAddress` = `0x180001000`
- Highest `EndAddress` = `0x1803EAC41`
- Sum of `(EndAddress - BeginAddress)` = **3,869,880 B** of unwind-covered code.
- After coalescing contiguous chained unwind ranges: **5,961 distinct procedures** (REA reports 7,514 via its own pass — delta is leaf fns without unwind + Ghidra cold-block splits).
- **UNWIND_INFO bodies are XOR-C4'd at rest** — Version byte reads `5` on disk, `1` after XOR-C4 decrypt. Loader decrypts before SEH/CFG scan.

Size histogram of raw entries (not coalesced):

| Size range (bytes) | Count |
|---:|---:|
| [0, 32) | 2,392 |
| [32, 64) | 2,043 |
| [64, 128) | 2,183 |
| [128, 256) | 1,707 |
| [256, 512) | 1,338 |
| [512, 1024) | 813 |
| [1024, 2048) | 398 |
| [2048, 4096) | 187 |
| [4096, 8192) | 64 |
| [8192, 16384) | 14 |
| [16384, 65536) | 6 |
| [65536, +∞) | 2 |

Stub-heavy; most <128 B. Long tail = dispatchers, crypto, large virtual methods. See `function-inventory-and-detection.md` §top-20 for the top end (biggest = `FUN_18001A840` at 248,834 B).

### 2.7 `.rsrc` (F201)

Resource directory: **1 resource only**.
- Type `0x18` = `RT_MANIFEST` (24)
- ID `0x02`
- Lang `0x0409` (en-US)
- Data `0x91` bytes at file off `0x509060`:

```xml
<?xml version='1.0' encoding='UTF-8' standalone='yes'?>
<assembly xmlns='urn:schemas-microsoft-com:asm.v1' manifestVersion='1.0'>
</assembly>
```

Empty assembly stub — satisfies MSVC's default manifest-embed without declaring deps. No `trustInfo`, no `requestedExecutionLevel`, no `compatibility`, no `dependentAssembly`. Zero icons, bitmaps, cursors, dialogs, menus, string tables, version info.

### 2.8 `.reloc` (F04)

- 83 base relocation blocks covering `0x001000 .. 0x4D5000` of VA space.
- **12,368 relocation records**.
- Type distribution: **100% IMAGE_REL_BASED_DIR64** (type 10). No HIGHLOW, no ABSOLUTE padding.
- Target distribution:
  - 92.3% point into `.rdata` (→ IAT/vtable fn-ptr slots)
  - 5.1% point into `.data` (→ global object ptrs)
  - 2.6% point into `.text` (→ computed-goto / vtable-in-code)

**Key observation**: XOR-C4'd fn-ptr slots in `.rdata` have the sentinel pattern `0xC4 C4 C4 C4 C4 XX XX XX` on disk (high 5 bytes = `0xC4`, low 3 bytes = XOR-encoded bytes of the low 3 of the real address). Base reloc fixes up the loaded image's `.rdata` slots IN-PLACE — but the XOR-C4 decrypt step happens BEFORE the OS loader does base reloc, otherwise the relocated addresses would be XOR'd with themselves. Order of operations at load:
1. Loader decrypts XOR-C4 regions (TLS cb? no — F204 showed 0 PEB walks in DllMain, so it's not TLS cb. Must be external `loader.exe` before mapping — see `injection-peb/external-loader-and-injection.md`).
2. OS maps image, applies base relocs over the decrypted `.rdata` slots.
3. OS runs TLS callbacks, then DllMain.

## 3. Data directories (F05)

16 `DataDirectory` slots, PE32+. Only **2 non-zero in scope** (plus the 3 small MSVC defaults):

| # | Name | VA | Size | Status |
|---|---|---|---|---|
| 0 | EXPORT | `0x00000000` | `0x00000000` | **EMPTY** — 0 exports (F200) |
| 1 | IMPORT | `0x004D982C` | `0x0000021C` | present, XOR-C4'd descriptors (26 DLLs; see `injection-peb/memory-and-handle-primitives.md`) |
| 2 | RESOURCE | `0x0051B000` | `0x000000F8` | present, 1 RT_MANIFEST |
| 3 | EXCEPTION | `0x004FA000` | `0x00020A84` | present, 11,147 entries → `.pdata` |
| 4 | SECURITY | `0x00000000` | `0x00000000` | **EMPTY** — unsigned DLL (loader signs externally — see `injection-peb/external-loader-and-injection.md`) |
| 5 | BASERELOC | `0x0051C000` | `0x00006338` | present → `.reloc` |
| 6 | DEBUG | `0x004C9C78` | `0x00000070` | present, XOR-C4'd (CODEVIEW + POGO + ILTCG; see `build-chain-and-init.md`) |
| 7 | ARCHITECTURE | `0` | `0` | EMPTY (reserved) |
| 8 | GLOBALPTR | `0` | `0` | EMPTY (not Itanium) |
| 9 | TLS | `0x004CDD9C` | `0x00000028` | present, XOR-C4'd (contents zeroed post-decrypt; see F70 + F204) |
| 10 | LOAD_CONFIG | `0x004CA168` | `0x00000148` | present, XOR-C4'd (security cookie seed `0x00002B992DDFA232`) |
| 11 | BOUND_IMPORT | `0` | `0` | EMPTY (modern DLLs) |
| 12 | IAT | `0x003EB000` | `0x00000FF0` | present, 510 slots × 8 B = `0xFF0` (XOR-C4'd first-thunk table) |
| 13 | DELAY_IMPORT | `0` | `0` | EMPTY (no delay-loaded DLLs at rest) |
| 14 | COM_DESCRIPTOR | `0` | `0` | EMPTY (not .NET) |
| 15 | reserved | `0` | `0` | EMPTY |

**EMPTY set of 8/10 scope slots** confirms minimal-director posture: no exports, no cert, no bound/delay imports, no .NET, no Itanium bits.

## 4. Physical layout — raw file map

### 4.1 Raw byte ranges

| Raw range | Length | Contents |
|---|---|---|
| `0x000000..0x000400` | `0x400` | PE headers (DOS + Rich + NT + section table) |
| `0x000400..0x3EA200` | `0x3E9E00` | `.text` (4.1 MB) |
| `0x3EA200..0x4DCA00` | `0xF2800` | `.rdata` (993 KB) |
| `0x4DCA00..0x4E8400` | `0xBA00` | `.data` (46 KB initialized) |
| `0x4E8400..0x509000` | `0x20C00` | `.pdata` (133 KB, 11,147 RUNTIME_FUNCTIONs) |
| `0x509000..0x509200` | `0x200` | `.rsrc` (1 RT_MANIFEST) |
| `0x509200..0x50F600` | `0x6400` | `.reloc` (25 KB, 12,368 relocs) |
| **`0x50F600..0xA0F600`** | **`0x500000`** (5,242,880 B) | **ZERO-PAD TAIL** |
| EOF @ `0xA0F600` | | 10,548,736 B total |

### 4.2 Zero-pad tail (F66)

**Exactly 5,242,880 B of `0x00`** from raw offset `0x50F600` to EOF at `0xA0F600`. Confirmed by whole-file 64 KB entropy scan: 80 consecutive 64 KB blocks each report entropy `0.0000`.

Hypotheses for the pad:
- (a) **NOT** a security certificate — `DataDirectory[4] SECURITY` points at `0x00000000`.
- (b) **NOT** overlay for Enigma unpack cache — no Enigma primitives present (F06 + F08 + F204 refute Enigma posture).
- (c) **Cosmetic size inflation** — most likely. 10.55 MB file with 50% zero-ratio reads as "large commercial DLL" to a naive filesize scanner but is actually 5 MB of code+data.
- (d) Reserved for future certificate/overlay without needing to resize the PE on disk.

Since Windows loader maps only up to `SizeOfImage = 0x523000` into memory, the 5 MB zero-tail **never reaches RAM**. YARA scans running against the virtual image will not see it; only disk-based AV touches it.

### 4.3 CheckSum (F91)

- Stored `OptionalHeader.CheckSum = 0x00000000`
- Computed PE checksum (standard `IMAGEHLP` algorithm over whole file including zero-pad) = **`0x00A19C55`**

Default when linking without `/RELEASE`. A valid non-zero checksum is only required for kernel-mode drivers and boot-time binaries; user-mode DLLs ship checksum-zero commonly.

## 5. Posture ground-truth table (from the 10 F-files)

| Claim | Value | Source |
|---|---|---|
| Image base | `0x180000000` | F01 |
| Entry point | `0x1803D7190` (DllMain MSVC wrapper) | F01 |
| Section count | 6 | F01 |
| DllCharacteristics | `0x0160` (no CFG bit) | F01 |
| Section flags | 100% stock MSVC defaults | F67 |
| SectionAlignment / FileAlignment | `0x1000` / `0x200` | F93 |
| CheckSum stored | `0x0` | F91 |
| CheckSum computed | `0x00A19C55` | F91 |
| `.text` size | 4,103,680 B raw | F01 |
| `.text` max entropy | 6.56 (no block >7.0) | F02/F08 |
| `.rdata` size | 993,280 B raw | F01 |
| `.data` density | 93.68% non-zero | F62 |
| RUNTIME_FUNCTION count | 11,147 | F03 |
| Coalesced proc count | 5,961 | F03 |
| Reloc block count | 83 | F04 |
| Reloc record count | 12,368 | F04 |
| Reloc type | 100% DIR64 | F04 |
| Reloc target split | 92.3% .rdata / 5.1% .data / 2.6% .text | F04 |
| Resource count | 1 (RT_MANIFEST empty stub) | F201 |
| Non-empty data dirs | IMPORT, RESOURCE, EXCEPTION, BASERELOC, DEBUG, TLS, LOAD_CONFIG, IAT | F05 |
| Empty data dirs | EXPORT, SECURITY, ARCH, GLOBAL, BOUND_IMPORT, DELAY_IMPORT, COM, reserved | F05 |
| Export count | 0 (EXPORT dir empty) | F200/F05 |
| Zero-pad tail | `0x50F600..0xA0F600` = 5,242,880 B of `0x00` | F66 |
| Whole-file entropy | 4.17 (dragged by zero tail) | F02/F08 |
| Payload-only entropy | ~6.0 (code-like) | F08 |

## 6. Phase C clone requirements

What a byte-exact Potassium-posture clone must emit:

1. **PE32+ with 6 sections**, same flags, `0x1000`/`0x200` alignment.
2. **DllCharacteristics `0x0160`** (no CFG bit). Scrub CFG header bit post-link.
3. **CheckSum `0x0`** (default MSVC behaviour; don't `/RELEASE`).
4. **Zero exports.** Produce a .DLL via /DLL with no `__declspec(dllexport)` or `.def` → EXPORT dir = empty.
5. **Single RT_MANIFEST `<assembly>` empty stub.** `/MANIFEST:EMBED` + minimal .manifest file.
6. **No SECURITY directory** at compile time (external `loader.exe` applies signature overlay separately).
7. **XOR-C4 whole `.rdata`** (including IMPORT, TLS, Debug, LoadConfig, IAT, UNWIND_INFO bodies in `.pdata`) at post-link. External loader decrypts in-memory before OS maps relocs.
8. **5 MB zero-pad tail** OPTIONAL — purely cosmetic; drop for smaller distribution. YARA scans virtual image, not disk.

## 7. Source files (archived in `_sources/`)

- F01 pe-header-deep (15.7 KB)
- F02 text-section-map (15.2 KB)
- F03 pdata-runtime-function (892 KB — full RUNTIME_FUNCTION dump)
- F04 reloc-content (10 KB)
- F05 empty-data-dirs (10 KB)
- F66 zero-tail (5.7 KB)
- F67 section-chars (6 KB)
- F91 checksum (3.5 KB)
- F93 alignment (7.7 KB)
- F201 resources (4.5 KB)
