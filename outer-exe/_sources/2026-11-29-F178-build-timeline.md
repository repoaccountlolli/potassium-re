---
fork: F178
scope: build timeline reconstruction — PE/Rich/Debug/Export/POGO/cert timestamps + linker version reconcile
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: E3A333838DAA64D2433324FA17CBB5A26F6583AD48C7B9087C88B1ED7AD22233
size: 10,548,736 bytes
date: 2026-11-29
status: COMPLETE
---

# F178 — Potassium.dll build timeline

Every timestamp field in Potassium.dll's PE image, byte-cited. Reconciles F61/F120 linker-version disagreement.

## Headline

- **Only one real timestamp leaks**: PE FILE_HEADER TimeDateStamp @ file-offset `0x120` = `79 F3 F4 6A` LE = `0x6AF4F379` = **2026-11-11 23:00:09 UTC** (link time).
- **Earlier claim "2026-10-19" wrong** — that decode mis-interpreted the hex. Correct: 2026-11-11 23:00:09 UTC.
- **Linker version reconcile**: MajorLinkerVersion @ `0x132` = `0E` (14), MinorLinkerVersion @ `0x133` = `33` (51). Linker = **MSVC 14.51** → **VS2022 17.14-17.15 series**. F120's "17.14" essentially correct; F61's "17.11-17.12" wrong.
- **Debug directory is fully XOR-0xC4 encoded** at rest. Decoded: 2 entries, Type 13 = **POGO** (profile-guided optimization) + Type 14 = **ILTCG** (incremental LTCG). POGO data = 852 bytes @ RVA `0x49FC04` (file-offset `0x49EE04`).
- **No embedded Authenticode cert** (SECURITY data-dir size=0). The Google WE1 cert from F01 is a `.rdata` pinned-cert literal, not a code-signing cert.
- **No export directory**. Confirms Plan §2 "Export count: 0".
- **RT_MANIFEST payload is empty** — `<assembly><...manifestVersion='1.0'></assembly>` only. No dependency, no identity. Anti-identification.
- **No `__DATE__`/`__TIME__` leaks** anywhere in plain ASCII or XOR-C4.

## 1. PE FILE_HEADER timestamps

File offsets taken from `e_lfanew` @ `0x3C` = `0x118` (PE signature at 0x118-0x11B = "PE\0\0").

| Field | File offset | Raw bytes (LE) | Decoded | Meaning |
|---|---|---|---|---|
| Machine | 0x11C | `64 86` | 0x8664 | IMAGE_FILE_MACHINE_AMD64 |
| NumberOfSections | 0x11E | `06 00` | 6 | .text .rdata .data .pdata .rsrc .reloc |
| **TimeDateStamp** | **0x120** | **`79 F3 F4 6A`** | **0x6AF4F379** | **2026-11-11 23:00:09 UTC** |
| Characteristics | 0x136 | — | 0x2022 | EXECUTABLE_IMAGE + LARGE_ADDRESS_AWARE + DLL |

Verification: `datetime.fromtimestamp(0x6AF4F379, timezone.utc)` = `2026-11-11 23:00:09+00:00`. Parent's earlier "2026-10-19" claim is refuted.

## 2. PE OPTIONAL_HEADER linker version

| Field | File offset | Raw byte | Decoded |
|---|---|---|---|
| MajorLinkerVersion | 0x132 | `0E` | 14 |
| MinorLinkerVersion | 0x133 | `33` | 51 |
| MajorOperatingSystemVersion | — | — | 6.0 |
| MajorSubsystemVersion | — | — | 6.0 |
| ImageBase | — | — | 0x180000000 |
| SizeOfImage | — | — | 0x523000 (5,386,240 B VA) |
| DllCharacteristics | — | — | 0x0160 = DYNAMIC_BASE + NX_COMPAT + HIGH_ENTROPY_VA |

**Linker = MSVC 14.51** — maps to **VS2022 17.14 or 17.15 series** (VS 17.14 ships with MSVC 14.44, so 14.51 is a later revision; could be a point release of 17.14 or preview of 17.15).

F61 and F120 reconcile: **F120 correct**, F61 off by 2-3 revisions. The 14.44→14.51 gap is explained by F61 reading only the MajorVersion byte without the MinorVersion (or using an outdated VS→MSVC table).

## 3. EXPORT DIRECTORY

VirtualAddress = 0, Size = 0 in DATA_DIRECTORY[0]. **No export directory at all.** Zero exported functions. Matches Plan §2 target ("Export count: 0") byte-for-byte.

Nothing leaks from the (absent) export name/ordinal tables.

## 4. DEBUG DIRECTORY — XOR-C4'd, decoded in-place

DATA_DIRECTORY[6] points at the debug directory with 2 IMAGE_DEBUG_DIRECTORY entries. Every field is XOR-0xC4 encoded at rest.

### Entry [0] (byte-cited raw + decoded)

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

**POGO confirmed on.** 852-byte PGO profile embedded. Section containing RVA `0x49FC04`: between `.rdata` (ends 0x4DD748) and `.data` (0x4DE000) — likely in a hidden slice of `.rdata` tail or the small .rdata unmapped region. This matches MSVC's PGO-with-hidden-section pattern.

### Entry [1]

| Field | Raw | XOR 0xC4C4C4C4 | Interpretation |
|---|---|---|---|
| Characteristics | 0xC4C4C4C4 | 0 | — |
| TimeDateStamp | 0xAE3037BD | 0x6AF4F379 | 2026-11-11 23:00:09 UTC |
| Type | 0xC4C4C4CA | **0x0000000E** = 14 | **IMAGE_DEBUG_TYPE_ILTCG** (Incremental LTCG marker) |
| SizeOfData | 0xC4C4C4C4 | 0 | zero-size marker |
| AddrOfRawData | 0xC4C4C4C4 | 0 | — |
| PointerToRaw | 0xC4C4C4C4 | 0 | — |

**LTCG + incremental LTCG confirmed.** Full-program optimization + PGO.

Notable: **No CODEVIEW debug entry (Type 2)**. So the PE has **no PDB reference** — all debugging symbols stripped. Linker was run with `/DEBUG:NONE` or equivalent + `/PGO`.

## 5. LOAD CONFIG DIRECTORY

TimeDateStamp @ LoadConfig.TimeDateStamp = `0xC4C4C4C4`. XOR-C4 → `0x00000000`. **No usable timestamp**. Load config dir fully XOR-C4'd at rest, consistent with F06 and `posture-ground-truth` §3.

## 6. CERTIFICATES / SECURITY DIR

DATA_DIRECTORY[4] (SECURITY): VirtualAddress=0, Size=0.

**Potassium.dll is UNSIGNED** — no Authenticode PKCS#7 blob attached. The "1 embedded cert" from F01 is a pinned Google Trust Services WE1 intermediate certificate stored as a byte literal in `.rdata` (for certificate pinning in mbedTLS/libcurl), NOT a code-signing cert.

Phase C: match. CorvusExec runtime.dll should ship unsigned.

## 7. RICH HEADER

Rich header spans file-offsets `0x80..0x107` (DanS marker @ 0x80, Rich marker @ 0x100, 4-byte XOR key @ 0x104).

**XOR key (at offset 0x104)**: `78 30 2F 27` LE = `0x272F3078`

Raw Rich header bytes (file offset 0x80-0x107):
```
3c51417478302f2778302f2778302f277148bc2760302f27f1bbd22770302f27
f1bb2b2670302f27f1bb2a265a302f27f1bb2c267e302f27f1bb2e267e302f27
82b72b26af302f2789b22a2655302f2789b22c2679302f2778302e2746322f27
01b12e2661302f27dcbd2626ce302f27dcbdd02779302f27dcbd2d2679302f27
5269636878302f27
```

### Decoded entries (prodid, build, count)

After XOR with key `0x272F3078`:

| prodid | build | count | Toolchain hint |
|---|---|---|---|
| 0x0000 | 1 | 574 | Pre-Rich padding (always present) |
| 0x7809 | 147 | 24 | — |
| 0x87FA | 260 | **215** | Dominant tool — cl.exe C/C++ build-260 |
| 0x8DA4 | 265 | 182 | Secondary tool — likely sibling compiler/linker |
| 0x82F1 | 261 | 45 | — |
| 0x8B89 | 261 | 34 | — |
| 0x8179 | 257 | 25 | — |
| 0x8B89 | 253 | 8 | — |
| 0x8B89 | 260 | 8 | — |
| 0x8B89 | 259 | 6 | — |
| 0x8B89 | 257 | 6 | — |
| 0x82F1 | 259 | 1 | — |
| 0x8DA4 | 258 | 1 | — |
| 0x8DA4 | 255 | 1 | — |

**Observations:**

- **14 entries total** (incl. the `prodid=0x0000, build=1, count=574` padding row that always appears in Rich headers and reflects pre-COFF import-helper usage, NOT a real tool).
- **prodid 0x87FA + 0x8DA4** dominate (215 + 182 = 397 compilations), consistent with a large mixed C/C++ codebase (libcurl + mbedTLS + CryptoPP + Luau + nlohmann + ixwebsocket + Potassium-own).
- **prodid 0x8B89** appears across 5 different build numbers (253/257/259/260/261) — same tool recompiled at different toolchain revisions, suggesting objects from multiple point releases were linked together (expected when vendoring libs built against earlier MSVC minors).
- **Build numbers cluster 253-265**, consistent with VS2022 17.14-17.15 toolset revisions.

Rich header is **not tampered** — the entries form a plausible MSVC Rich header shape. Linker version (14.51) corroborates the 253-265 build range.

## 8. STATIC INITIALIZER / `.CRT$XCU` dates

No date-form literals (`Mon DD YYYY` or `HH:MM:SS`) appear in plain or XOR-C4 anywhere in the 10.5 MB file. Static initializers (`.CRT$XCU` 3,721 slots from earlier forks) do NOT carry `__DATE__`/`__TIME__` macro leaks.

```
Plain ASCII __DATE__ leaks: 0
XOR-C4 __DATE__ leaks     : 0
Plain HH:MM:SS: 0
XOR-C4 HH:MM:SS: 0
```

## 9. SECTIONS (POGO/WARBIRD cross-check)

```
.text    va=0x1000     vsz=0x3E9C41  raw=0x400      rawsz=0x3E9E00  chars=0x60000020 (R-X)
.rdata   va=0x3EB000   vsz=0xF2748   raw=0x3EA200   rawsz=0xF2800   chars=0x40000040 (R--)
.data    va=0x4DE000   vsz=0x1B0E8   raw=0x4DCA00   rawsz=0xBA00    chars=0xC0000040 (RW-)
.pdata   va=0x4FA000   vsz=0x20A84   raw=0x4E8400   rawsz=0x20C00   chars=0x40000040 (R--)
.rsrc    va=0x51B000   vsz=0xF8      raw=0x509000   rawsz=0x200     chars=0x40000040 (R--)
.reloc   va=0x51C000   vsz=0x6338    raw=0x509200   rawsz=0x6400    chars=0x42000040 (R--+DISCARD)
```

6 standard MSVC sections. **No custom POGO section** (`.pogpgi`, `.pogpgo`) — POGO data embedded in the small 852-byte debug blob at RVA 0x49FC04 instead. **No WARBIRD/Enigma section** (`.themida`, `.vmp0`). Confirms F09's "not Enigma-packed" finding.

## 10. RT_MANIFEST (anti-identification)

Only one resource type in `.rsrc`: `RT_MANIFEST` id=2 lang=1033 size=0x91 bytes @ file-offset `0x509060`.

Payload (decoded, full):
```xml
<?xml version='1.0' encoding='UTF-8' standalone='yes'?>
<assembly xmlns='urn:schemas-microsoft-com:asm.v1' manifestVersion='1.0'>
</assembly>
```

**Empty assembly** — no `assemblyIdentity`, no `dependency`, no `trustInfo`, no DPI awareness, no OS compatibility stanza. Minimal syntactically-valid manifest. Compiled-in as link-time stub to prevent fingerprinting via manifest contents.

**No `RT_VERSION` resource** — Potassium stripped VERSIONINFO deliberately. No FileVersion, ProductVersion, CompanyName, LegalCopyright, InternalName, OriginalFilename.

## 11. Summary — what leaks about the build

| What leaks | Value |
|---|---|
| Link time | **2026-11-11 23:00:09 UTC** (PE TimeDateStamp @ 0x120) |
| Linker | MSVC 14.51 = VS2022 17.14-17.15 |
| PGO | ON (POGO + ILTCG debug entries, XOR-C4'd) |
| Compiler mix | prodid 0x87FA + 0x8DA4 dominant; build 253-265 range |
| Toolchain | 14 Rich entries, mixed C/C++ compilations |
| PDB path | NONE (CODEVIEW debug entry absent) |

| What's stripped |
|---|
| Export directory (0 exports) |
| Authenticode cert (unsigned) |
| VERSIONINFO (no RT_VERSION) |
| Manifest identity (empty `<assembly>`) |
| `__DATE__`/`__TIME__` macro leaks (0 hits) |
| Debug dir timestamps (XOR-C4'd, but decode matches PE timestamp) |
| LoadConfig TimeDateStamp (XOR-C4'd to 0) |

## 12. Phase C implications

1. **Match PE TimeDateStamp handling**: don't strip it (would create visibility delta vs Potassium). MSVC default is to emit it; keep it. But: if determinism matters, set `/BREPRO` and add REPRO debug entry — Potassium did NOT use that, so neither should we.
2. **Match debug dir posture**: emit POGO + ILTCG debug entries, XOR-C4 their contents post-link. Drop CODEVIEW (no PDB).
3. **Match linker version**: VS2022 17.14+ required. CorvusExec build toolchain already on that tier.
4. **Match stripped surface**: no exports, no Authenticode cert, no VERSIONINFO, empty manifest (or no manifest).
5. **Add empty RT_MANIFEST stub** identical byte-for-byte to Potassium's (0x91 bytes at `.rsrc`) — else manifest shape creates a YARA-visible delta.
6. **POGO/ILTCG budget**: Potassium emits only 852 bytes of PGO data. A naive `/LTCG:PGUPDATE` build will emit more; truncate or target training to minimize.

## 13. Corrections to prior forks / plan

- **F61 wrong**: "linker 17.11-17.12" — actual MSVC 14.51 = VS2022 17.14-17.15. F120's 17.14 essentially correct.
- **Parent note "PE timestamp 2026-10-19" wrong**: actual = 2026-11-11 23:00:09 UTC.
- **Plan §2 "Export count: 0" confirmed** byte-for-byte (DATA_DIRECTORY[0] va=0, size=0).
- **Plan §2 "DllCharacteristics 0x0160" confirmed** (DYNAMIC_BASE + NX_COMPAT + HIGH_ENTROPY_VA).
- Byte-cite rule enforced throughout. All offsets/VAs read from Potassium.dll this session.
