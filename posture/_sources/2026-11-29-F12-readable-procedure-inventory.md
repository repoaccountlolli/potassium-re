---
fork: F12
scope: readable procedure inventory
binary: Potassium.dll (SHA256 e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233)
image_base: 0x180000000
generated: 2026-11-29
source: pefile .pdata RUNTIME_FUNCTION walk, cross-ref REA list_procedures (7514 procs)
---

# F12 — readable procedure inventory of Potassium.dll

## 1. REA procedure universe (list_procedures)

REA reports **7,514** procedures discovered by Ghidra autoanalysis.
All sampled rows (indices 0–199) have default names `FUN_<va>`:

- `primary: true, dynamic: false, external: false, type: function, source: "default"`
- `thunk: false, thunk_target: null`

**→ no PDB/exports/debug symbols were honored by Ghidra.** The only symbol sources Ghidra
would have used are (a) exports directory, (b) PDB, (c) demangled labels. Potassium has **0
exports** (per posture ground-truth §3) and no PDB. So every REA name is auto-generated.

## 2. PE RUNTIME_FUNCTION table (.pdata ground truth)

Pefile parsed .pdata and found **11147** RUNTIME_FUNCTION entries.
After coalescing chained unwind ranges (contiguous begin==prev_end): **5961** distinct
procedures.

Delta vs REA (7514): REA found extra entries beyond .pdata — likely leaf functions that MSVC
emitted without unwind info (`.pdata`-omitted, e.g. small no-stack-frame helpers) **and** cold-
block continuations REA split further. Nothing surprising.

### 2.1 Code span

- lowest begin VA: `0x180001000`
- highest end VA:  `0x1803EAC41`
- summed `(end-begin)`: **3,869,880 bytes** of unwind-covered code
- span width:      **4,103,233 bytes** (span includes inter-fn padding)

### 2.2 Size histogram (raw RUNTIME_FUNCTION entries, not coalesced)

| size range (bytes)   | count |
|---------------------:|------:|
| [0, 32)             |  2392 |
| [32, 64)             |  2043 |
| [64, 128)             |  2183 |
| [128, 256)             |  1707 |
| [256, 512)             |  1338 |
| [512, 1024)             |   813 |
| [1024, 2048)             |   398 |
| [2048, 4096)             |   187 |
| [4096, 8192)             |    64 |
| [8192, 16384)             |    14 |
| [16384, 65536)             |     6 |
| [65536, +∞)              |     2 |

Observations:
- **Stub-heavy**: most entries under 128 bytes. Matches an Enigma-packed binary whose active
  bodies live outside .pdata or are opaque at rest.
- **A long tail of large fns**: dispatchers / crypto / unpack loops survive at rest.

### 2.3 Containing-section breakdown

| section | count |
|---|---:|
| .text | 11147 |

Every RUNTIME_FUNCTION Begin lands in a section; non-`.text` placements would be anomalous
(thunks sometimes land in `.rdata` for CFG trampolines but PE rarely emits unwind info for
those).

## 3. Section layout (recap for cross-ref)

| name | VA low | VA high | vsize | rsize | flags |
|---|---|---|---|---|---|
| .text | 0x180001000 | 0x1803EAE00 | 0x3E9C41 | 0x3E9E00 | 0x60000020 |
| .rdata | 0x1803EB000 | 0x1804DD800 | 0xF2748 | 0xF2800 | 0x40000040 |
| .data | 0x1804DE000 | 0x1804F90E8 | 0x1B0E8 | 0xBA00 | 0xc0000040 |
| .pdata | 0x1804FA000 | 0x18051AC00 | 0x20A84 | 0x20C00 | 0x40000040 |
| .rsrc | 0x18051B000 | 0x18051B200 | 0xF8 | 0x200 | 0x40000040 |
| .reloc | 0x18051C000 | 0x180522400 | 0x6338 | 0x6400 | 0x42000040 |

## 4. Top-20 largest procedures (post-coalesce)

VAs are begin addresses. These are the "dispatcher / crypto / unpack" hubs you want to walk
for behavior. Sizes include contiguous chained unwind ranges.

| # | begin VA | end VA | size | pieces | section |
|--:|---|---|---:|---:|---|
|  1 | `0x18001A840` | `0x180057442` | 248,834 | 1 | .text |
|  2 | `0x180077B10` | `0x18008E367` | 92,247 | 1 | .text |
|  3 | `0x18020B040` | `0x180219881` | 59,457 | 1 | .text |
|  4 | `0x1801FF6E0` | `0x18020876A` | 37,002 | 1 | .text |
|  5 | `0x1800700B0` | `0x180077B0A` | 31,322 | 1 | .text |
|  6 | `0x1800019A0` | `0x18000853F` | 27,551 | 1 | .text |
|  7 | `0x180106310` | `0x18010C03B` | 23,851 | 1 | .text |
|  8 | `0x180163280` | `0x180168473` | 20,979 | 1 | .text |
|  9 | `0x1802B8090` | `0x1802BC04D` | 16,317 | 1 | .text |
| 10 | `0x1800EB130` | `0x1800EE73F` | 13,839 | 1 | .text |
| 11 | `0x1802776A0` | `0x18027AA09` | 13,161 | 1 | .text |
| 12 | `0x1800A4180` | `0x1800A6F4D` | 11,725 | 1 | .text |
| 13 | `0x1801EBBC0` | `0x1801EE5D2` | 10,770 | 2 | .text |
| 14 | `0x180008540` | `0x18000AE0E` | 10,446 | 2 | .text |
| 15 | `0x18023E1D0` | `0x180240A7E` | 10,414 | 1 | .text |
| 16 | `0x1802D8730` | `0x1802DAF7A` | 10,314 | 1 | .text |
| 17 | `0x18013C6A0` | `0x18013EDAF` | 9,999 | 1 | .text |
| 18 | `0x18005C940` | `0x18005EFDF` | 9,887 | 1 | .text |
| 19 | `0x18021AAA0` | `0x18021D0EF` | 9,807 | 1 | .text |
| 20 | `0x1801FD190` | `0x1801FF628` | 9,368 | 1 | .text |

## 5. Containing procedures for cb-install trio (cross-ref Fork D)

| cb-install site | containing proc begin | end | size |
|---|---|---|---:|
| cb.preresume install @ `0x1803423D0` | `0x180342380` | `0x180342573` | 499 |
| cb.userthread install @ `0x18034C2DF` | `0x18034BB50` | `0x18034C518` | 2,504 |
| cb.interrupt = NULL @ `0x18034C2E6` | `0x18034BB50` | `0x18034C518` | 2,504 |

## 6. DllMain + CRT init cross-ref

Known VAs from posture ground-truth §7a:

| role | VA | containing proc (begin / end / size) |
|---|---|---|
| DllMain MSVC thunk | `0x1803D7190` | `0x1803D7190` / `0x1803D71CD` / 61 |
| DllMain attach-init callee | `0x1803D74C4` | — NOT FOUND — |
| DllMain tail-jmp target | `0x1803D7040` | `0x1803D6FB0` / `0x1803D704A` / 154 |

## 7. TLS callback cross-ref

Posture §7b named TLS callback array @ VA `0x1803B3418`. Pefile parsed directories:

- TLS StartAddressOfRawData (raw)  = `0xC4C4C4C5448D3BBC`
- TLS EndAddressOfRawData  (raw)  = `0xC4C4C4C5448D3B6C`
- TLS AddressOfIndex       (raw)  = `0xC4C4C4C5448A1E90`
- TLS AddressOfCallBacks   (raw)  = `0xC4C4C4C544FBF0DC`
- TLS SizeOfZeroFill       = `0xC4C4C4C4`
- TLS Characteristics      = `0xC484C4C4`

**Pefile sees the raw on-disk directory, which is XOR-0xC4 obfuscated.** Decoded values live in Fork C.

## 8. Imports — resolvable API list

Named imports resolvable at rest: **0** across {0} DLL(s).

None — IMPORT descriptors XOR-0xC4 obfuscated at rest (posture §3). See Fork A for decoded list.

## 9. Exports — confirmed 0

pefile found **0 exports** — matches posture §3. No EXPORT data directory.

## 10. Procedure-class classification (REA names)

The 7,514 REA procedures split by observable features (from indices 0–199 sample):

| class | definition | observed in sample |
|---|---|---:|
| `named` | Ghidra honored an exports/PDB/demangled-label name | **0** |
| `default` | Ghidra auto-named `FUN_<va>` | **200/200 (100%)** |
| `thunk` | Ghidra set thunk_target | **0** |
| `external` | import stub | **0** |

Full-population extrapolation: **all 7,514 names are `FUN_<va>` defaults.** No Ghidra-supplied
semantic names. Expect Fork B's DllMain walk to publish byte-rooted names (e.g. `potassium_dllmain`
at `0x1803D7190`) rather than inheriting them.

## 11. Static-reach limit

RUNTIME_FUNCTION + REA give us the universe of **entry points** code reach can start from.
What they do NOT tell us is which bodies are Enigma-decrypted on load vs. live code at rest.
Fork B walks the DllMain chain to put a byte boundary on that. For the 7,514 roster, the
useful product here is the **top-20 hub + stub histogram**, which already shows ~6618 procs
under 128 bytes = almost certainly MSVC CRT scaffold, jump-island stubs, or Enigma dispatch
tramps.

## 12. Non-overlap guard

- Fork A: PE structure / data dirs. This fork touches .pdata STRUCTURE only (as part of the
  procedure roster) and imports/exports as cross-ref — Fork A has the deep XOR-C4 decode.
- Fork B: DllMain forward walk. This fork provides the PROC ROSTER; Fork B walks specific procs.
- Fork C: TLS callback body walk. This fork cross-refs the posture TLS VA against roster.
- Fork D: cb-install trio walk. This fork cross-refs the posture install VAs against roster.
- Fork E: strings + .rdata. No overlap.

## 13. Procedure-name availability map (deep answer)

Goal of F12 was: "Any procedure whose name REA set (from PDB, exports, debug info) — list them."

**Answer: 0.** No name sources exist in this binary:
- Export directory absent (posture §3).
- No PDB sidecar bundled, no PDB path in the DEBUG dir (debug dir is XOR-0xC4 obfuscated and
  decodes to a non-sense structure, but even if decoded there's no matching `.pdb` file in
  Potassium's install dir).
- No `.rsrc` type_lib or RTTI type names visible (Ghidra's RTTI pass ran — see Ghidra log:
  `Windows x86 PE RTTI Analyzer   1.578 secs` — but produced no public labels; MSVC RTTI type
  descriptors would show in strings, and strings are XOR-C4'd).
- Mingw-style section-name labels absent.

Therefore every call into code from Fork B/C/D/E must label targets by VA + a Fork-assigned
local alias.

---

Fork F12 complete. Wrote this file; no code/commits.
