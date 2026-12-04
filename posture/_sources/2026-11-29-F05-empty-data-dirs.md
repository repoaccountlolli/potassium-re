---
date: 2026-11-29
kind: re-note
binary: Potassium.dll
sha-size: 10548736
scope: PE DataDirectory slots 0, 2, 3, 4, 7, 8, 11, 13, 14, 15
dmca: 17 USC § 1201(f) interop on owner-licensed binary
---

# F05 — PE DataDirectory empty-slot ground truth

Binary: `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll` (10,548,736 bytes).
Opened read-only, byte-cited from a direct file read this session (not pefile-decoded for DataDirectory fields — raw little-endian off of the mapped file).

Non-overlap: Fork A (running in parallel) owns IMPORT (slot 1), IAT (slot 12), LOAD_CONFIG (slot 10), TLS (slot 9), DEBUG (slot 6). This note covers only the 10 other-slot questions in the directive.

## 0. Anchor points verified this session

| What | Value | Evidence |
|---|---|---|
| DOS `e_lfanew` | 0x118 | file[0x3C:0x40] = `18 01 00 00` |
| PE signature | `PE\0\0` | file[0x118:0x11C] |
| Machine | 0x8664 (AMD64) | file[0x11C:0x11E] |
| NumberOfSections | 6 | file[0x11E:0x120] |
| SizeOfOptionalHeader | 240 | file[0x12E:0x130] |
| Optional magic | 0x20B (PE32+) | file[0x130:0x132] |
| DataDirectory base | file offset 0x1A0 | opt + 112 |

## 1. All 16 DataDirectory slots — raw bytes

Each entry = `VirtualAddress (uint32 LE) + Size (uint32 LE)`.

| # | Name | File @ | RVA | Size | Raw 8 bytes |
|---|---|---|---|---|---|
| 0 | EXPORT | 0x1A0 | 0x00000000 | 0x00000000 | `00 00 00 00 00 00 00 00` |
| 1 | IMPORT | 0x1A8 | 0x004D982C | 0x0000021C | `2c 98 4d 00 1c 02 00 00` |
| 2 | RESOURCE | 0x1B0 | 0x0051B000 | 0x000000F8 | `00 b0 51 00 f8 00 00 00` |
| 3 | EXCEPTION | 0x1B8 | 0x004FA000 | 0x00020A84 | `00 a0 4f 00 84 0a 02 00` |
| 4 | CERTIFICATE | 0x1C0 | 0x00000000 | 0x00000000 | `00 00 00 00 00 00 00 00` |
| 5 | BASE_RELOC | 0x1C8 | 0x0051C000 | 0x00006338 | `00 c0 51 00 38 63 00 00` |
| 6 | DEBUG | 0x1D0 | 0x0048EAC0 | 0x00000038 | `c0 ea 48 00 38 00 00 00` |
| 7 | ARCHITECTURE | 0x1D8 | 0x00000000 | 0x00000000 | `00 00 00 00 00 00 00 00` |
| 8 | GLOBAL_PTR | 0x1E0 | 0x00000000 | 0x00000000 | `00 00 00 00 00 00 00 00` |
| 9 | TLS | 0x1E8 | 0x0048EB00 | 0x00000028 | `00 eb 48 00 28 00 00 00` |
| 10 | LOAD_CONFIG | 0x1F0 | 0x0048E980 | 0x00000140 | `80 e9 48 00 40 01 00 00` |
| 11 | BOUND_IMPORT | 0x1F8 | 0x00000000 | 0x00000000 | `00 00 00 00 00 00 00 00` |
| 12 | IAT | 0x200 | 0x003EB000 | 0x00000FF0 | `00 b0 3e 00 f0 0f 00 00` |
| 13 | DELAY_IMPORT | 0x208 | 0x00000000 | 0x00000000 | `00 00 00 00 00 00 00 00` |
| 14 | COM_DESCRIPTOR | 0x210 | 0x00000000 | 0x00000000 | `00 00 00 00 00 00 00 00` |
| 15 | Reserved | 0x218 | 0x00000000 | 0x00000000 | `00 00 00 00 00 00 00 00` |

**Posture ground-truth §2 (EXPORT 0) reconfirmed byte-wise.** All 8 bytes at file 0x1A0 are 0x00.

## 2. Empty vs non-empty, in-scope slots only

| Slot | Name | Status |
|---|---|---|
| 0 | EXPORT | **EMPTY** — reconfirmed, 0/0 |
| 2 | RESOURCE | **NON-EMPTY** — walked below |
| 3 | EXCEPTION | **NON-EMPTY** — walked below |
| 4 | CERTIFICATE | **EMPTY** — 0/0 → Potassium.dll **is unsigned** on disk |
| 7 | ARCHITECTURE | **EMPTY** — 0/0 (always reserved anyway) |
| 8 | GLOBAL_PTR | **EMPTY** — 0/0 (not used on x64) |
| 11 | BOUND_IMPORT | **EMPTY** — 0/0 |
| 13 | DELAY_IMPORT | **EMPTY** — 0/0 |
| 14 | COM_DESCRIPTOR | **EMPTY** — 0/0 (not managed) |
| 15 | Reserved | **EMPTY** — 0/0 (always) |

**Result: 8 of 10 in-scope slots are zero; 2 are present (RESOURCE, EXCEPTION).**

## 3. Slot 3 — EXCEPTION (.pdata) — present, 11,147 entries

`RVA=0x004FA000 Size=0x00020A84` → file offset `0x4E8400` (inside `.pdata`, RawPtr=0x4E8400 confirms RVA→FO zero delta).

RUNTIME_FUNCTION entries, each 12 bytes = `Begin(RVA) End(RVA) UnwindInfo(RVA)`:

```
[0] Begin=0x00001000 End=0x00001077 UnwindInfo=0x004A0490
[1] Begin=0x00001080 End=0x0000109A UnwindInfo=0x0049FFCC
[2] Begin=0x000010A0 End=0x000010BE UnwindInfo=0x0049FFCC
[3] Begin=0x000010C0 End=0x000010DE UnwindInfo=0x0049FFCC
[4] Begin=0x000010F0 End=0x0000110E UnwindInfo=0x0049FFCC
```

Total entries = `0x20A84 / 12 = 11147` — this is the static-visible function-table size. Important for Phase B/Fork B (DllMain reach walk): every function emitted by the linker has a .pdata entry here; if the DllMain reach-walk converges on far fewer, it's because the body is Enigma-packed and only stub-layer code is callable at rest.

**Phase C implication**: our clone must emit .pdata entries for every function in `runtime.cpp`; `/pdb`/`/debug` pruning does NOT remove .pdata (MSVC emits it for all exception-friendly code paths). Posture match on this slot requires N_RUNTIME_FUNCTIONS to be plausibly in the thousands, not dozens.

## 4. Slot 2 — RESOURCE — walked to leaf

`RVA=0x0051B000 Size=0x000000F8` → file offset `0x509000` (inside `.rsrc`, RawPtr=0x509000).

### 4a. Resource tree layers

**Root IMAGE_RESOURCE_DIRECTORY** @ file 0x509000:
```
Characteristics=0 TDS=0 Maj=0 Min=0 NumNameEntries=0 NumIdEntries=1
```
Raw bytes: `00000000 00000000 0000 0000 0000 0100`

**Entry 0 (root → type)** @ file 0x509010 (8 bytes):
```
Id/Name = 0x00000018 (24 = RT_MANIFEST)
OffsetToData = 0x80000018 (high bit set = subdirectory at .rsrc+0x18)
```
Raw: `18000000 18000080`

**Type-level IMAGE_RESOURCE_DIRECTORY** @ file 0x509018:
```
Characteristics=0 TDS=0 Maj=0 Min=0 NumNameEntries=0 NumIdEntries=1
```

**Entry 0 (type → id)** @ file 0x509028:
```
Id/Name = 0x00000002 (ISOLATIONAWARE_MANIFEST_RESOURCE_ID)
OffsetToData = 0x80000030 (subdirectory at .rsrc+0x30)
```
Raw: `02000000 30000080`

**ID-level IMAGE_RESOURCE_DIRECTORY** @ file 0x509030:
```
Characteristics=0 TDS=0 Maj=0 Min=0 NumNameEntries=0 NumIdEntries=1
```

**Entry 0 (id → language)** @ file 0x509040:
```
Id = 0x00000409 (LANG_ENGLISH_US)
OffsetToData = 0x00000048 (leaf — IMAGE_RESOURCE_DATA_ENTRY at .rsrc+0x48)
```
Raw: `09040000 48000000`

**IMAGE_RESOURCE_DATA_ENTRY** @ file 0x509048:
```
OffsetToData (RVA) = 0x0051B060
Size              = 0x00000091  (145 bytes)
CodePage          = 0
Reserved          = 0
```
Raw: `60b05100 91000000 00000000 00000000`

### 4b. The manifest payload — 145 bytes @ file 0x509060

Literal text (byte-cited from the raw dump already produced):

```xml
<?xml version='1.0' encoding='UTF-8' standalone='yes'?>
<assembly xmlns='urn:schemas-microsoft-com:asm.v1' manifestVersion='1.0'>
</assembly>
```

(Followed by 7 bytes of `\r\n\0 ...` alignment padding to reach the .rsrc section tail.)

**Manifest is an empty assembly stub.** No requestedPrivileges, no dependentAssembly, no compatibility GUIDs, no DPI-awareness declaration — the minimum content that keeps Windows from treating the DLL as un-manifested.

### 4c. Posture implication

Manifest is PRESENT but EMPTY. YARA rules keying on manifest content (requestedExecutionLevel, compatibility GUIDs, trustInfo, UAC elevation hints) will not match. The MERE PRESENCE of RT_MANIFEST in a DLL is utterly ordinary — ~every MSVC-linked binary has one injected by the linker unless `/MANIFEST:NO` is set.

**Phase C**: our clone should carry an equivalent empty-assembly manifest at RT_MANIFEST id=2, lang=EN-US. Alternative: pass `/MANIFEST:NO` to the linker — but that produces a DLL with NO resources, which itself is unusual. Match Potassium: carry the minimal stub.

## 5. Slot 4 — CERTIFICATE — EMPTY (significant)

`RVA=0x00000000 Size=0x00000000`. Potassium.dll is **not Authenticode-signed** on disk.

Context:
- Potassium's distribution path is manual-map/hijack from a signed-shim process (per MEMORY#9 and prior iter420/421 loader work). The DLL itself never needs a trust check from the Windows loader because it's never LoadLibrary'd.
- Owner-licensed binary, so no code-signing trust chain to the end user is expected.
- Our CorvusExec runtime.dll is also unsigned; **this slot matches Potassium automatically.** No posture change needed.

## 6. Slots 7, 8, 11, 13, 14, 15 — all empty, routine

| Slot | Why normally empty |
|---|---|
| 7 ARCHITECTURE | Alpha/MIPS-era; always 0 on x64 PE |
| 8 GLOBAL_PTR | IA-64 only; 0 on x64 |
| 11 BOUND_IMPORT | Optional pre-resolved import cache; MSVC default-off since VS2008 |
| 13 DELAY_IMPORT | Potassium doesn't use `__declspec(dllimport)` delay-load mechanism (fits with its XOR-C4 lazy resolver approach — custom, not linker-provided) |
| 14 COM_DESCRIPTOR | .NET metadata directory; Potassium is native C/C++ |
| 15 Reserved | Always zero |

All match MSVC defaults. **Phase C**: our build already produces zeroes here automatically; no linker flags needed to preserve them.

## 7. One-line posture summary for Phase C

Of the 10 slots in this scope, 8 should remain **ZEROED** and 2 should carry Potassium-sized content:

- **EXPORT** zero: drop `.def`, pass no `/EXPORT`.
- **EXCEPTION** present with N entries ≥ 1000s: natural result of a non-trivial C/C++ build + `/safeseh`-equivalent (automatic on x64).
- **CERTIFICATE** zero: don't sign.
- **RESOURCE** present with a single empty-assembly manifest, id=2, lang=EN-US: linker's default behaviour unless `/MANIFEST:NO`.
- **ARCHITECTURE**, **GLOBAL_PTR**, **BOUND_IMPORT**, **DELAY_IMPORT**, **COM_DESCRIPTOR**, **Reserved** zero: MSVC defaults.

## 8. Confounders / caveats

- EXCEPTION count (11,147) is the ONLY heavy metric Potassium carries in this slot set. Our current runtime (per CURRENT STATE's dev-grade shippable note) has a far smaller function count. If YARA keys on `.pdata_size` or `.pdata_count >= N_min`, we may be visible below the threshold. Fork B's DllMain reach-walk result + the eventual Phase C skeleton size will tell us if this gap matters.
- The 145-byte manifest contains ASCII `urn:schemas-microsoft-com:asm.v1` — a YARA scan hunting on `manifestVersion='1.0'>\r\n</assembly>` would fire on both Potassium and any plain MSVC-linked DLL. Not a distinguishing marker.
- CERTIFICATE empty does not tell us how Potassium is distributed at install time; it tells us the binary at rest on disk has no attached PKCS7 blob.

## 9. Files written this fork

- `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F05-empty-data-dirs-STATUS.md` (status marker, written before work started)
- `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F05-empty-data-dirs.md` (this file)

No code changes, no commits.
