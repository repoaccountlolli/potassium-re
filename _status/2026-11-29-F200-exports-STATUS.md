---
date: 2026-11-29
fork: F200
scope: Potassium.dll export directory bytes vs Plan §2 "0 exports" / F178 "size=0"
status: DONE-with-scope-error
---

# F200 STATUS

**Fork scope not met.** F200 was meant to byte-verify F178's `DataDirectory[0] EXPORT size=0` claim. Address used (`0x1800001A8`) was off by 8 bytes — that address is **DataDirectory[1] IMPORT**, not DataDirectory[0] EXPORT.

**F178 EXPORT claim remains undisproven by this fork.** No contradicting bytes captured.

## What was actually captured

- IMAGE_IMPORT_DESCRIPTOR array @ VA `0x18049982C`, Size `0x21C` (540 bytes = ~27 descriptors)
- First 40 bytes read + XOR-0xC4 decoded
- Descriptor #1 plausible shape (RVA-shaped OriginalFirstThunk/Name/FirstThunk)
- Descriptor #2 malformed — TimeDateStamp/ForwarderChain fields hold RVA-shaped values, suggests either layout shift or alignment off

This is ORIGINAL ground-truth for the IMPORT descriptor array that other forks (F178, F187) did not capture at this granularity.

## What this fork DOES NOT prove

- F178 "size=0" EXPORT dir — not addressed
- Plan §2 line 48 "Export count 0" — unchanged
- Export directory contents — unread

## PE32+ DataDirectory layout reference (for next fork)

Anchor = PE signature VA (from DOS header e_lfanew). For Potassium.dll:
- DOS header e_lfanew @ `0x18000003C` = `0x118`
- PE signature VA = `0x180000118`
- COFF header starts @ PE+4 = `0x18000011C`
- OptHdr starts @ PE+24 = `0x180000130`
- DataDirectory array starts @ OptHdr+112 (PE32+) = `0x18000011C + 24 + 112 - 4 = 0x1800001A0`

| Index | DataDir VA | Purpose |
|---|---|---|
| 0 | `0x1800001A0` | **EXPORT** ← F178 target |
| 1 | `0x1800001A8` | **IMPORT** ← F200 actually read |
| 2 | `0x1800001B0` | RESOURCE |
| 3 | `0x1800001B8` | EXCEPTION |
| 4 | `0x1800001C0` | SECURITY |
| 5 | `0x1800001C8` | BASERELOC |
| 6 | `0x1800001D0` | DEBUG |
| 7 | `0x1800001D8` | ARCHITECTURE |
| 8 | `0x1800001E0` | GLOBALPTR |
| 9 | `0x1800001E8` | TLS |
| 10 | `0x1800001F0` | LOAD_CONFIG |

## Actual bytes captured (IMPORT, not EXPORT)

Read `0x1800001A8` (8 bytes, DataDirectory[1] IMPORT):
```
2c 98 4d 00  1c 02 00 00
```
→ VA `0x004D982C`, Size `0x21C` (540 bytes) — IMPORT descriptor array.

Read `0x18049982C` (40 bytes, IMAGE_IMPORT_DESCRIPTOR array head, XOR-0xC4):
```
Raw:     54 a5 8d c4  c4 c4 c4 c4  c4 c4 c4 c4  c4 49 8d c4
         a4 b3 8d c4  6c 98 8d c4  84 a2 8d c4  ec 9d 8d c4
         c4 c4 c4 c4  c4 c4 c4 c4
XOR C4:  90 61 49 00  00 00 00 00  00 00 00 00  00 8D 49 00
         60 77 49 00  A8 5C 49 00  40 66 49 00  28 59 49 00
         00 00 00 00  00 00 00 00
```

**Descriptor #1 (bytes 0–19):**
| Field | Value | Note |
|---|---|---|
| OriginalFirstThunk | `0x00496190` | ILT RVA |
| TimeDateStamp | `0x00000000` | canonical 0 |
| ForwarderChain | `0x00000000` | canonical 0 |
| Name RVA | `0x00498D00` | DLL name string |
| FirstThunk | `0x00497760` | IAT RVA |

**Descriptor #2 (bytes 20–39):**
| Field | Value | Note |
|---|---|---|
| OriginalFirstThunk | `0x00495CA8` | ILT RVA |
| TimeDateStamp | `0x00496640` | **NON-ZERO — anomaly** |
| ForwarderChain | `0x00495928` | **NON-ZERO — anomaly** |
| Name RVA | `0x00000000` | **NULL — anomaly** |
| FirstThunk | `0x00000000` | **NULL — anomaly** |

Descriptor #2 shape is unusual. Hypotheses:
1. Potassium scrubs Name RVA and FirstThunk of some descriptors (only first ~5-7 "visible" ones are complete — matches Plan §2 "DllMain ≤7 APIs matching Potassium's XOR-C4 IAT set")
2. The non-zero TimeDateStamp/ForwarderChain values are leftover bytes from a different pre-link structure the obfuscator didn't zero
3. Descriptor #2 is a decoy; only #1 points at a real DLL

## Verdict

- **F178 "EXPORT size=0" claim NOT verified by F200** (wrong offset read).
- **Plan §2 line 48 "Export count 0"** direction **unchanged** by this fork.
- **New finding** (unrelated to original scope): Potassium's IMAGE_IMPORT_DESCRIPTOR array has a first descriptor with plausible shape and a second descriptor with scrubbed Name/FirstThunk — consistent with the "hidden maximal IAT" model where only a tiny visible-IAT descriptor set is complete and additional descriptors are stubbed.
- **F200 recommended re-run as F200b**: single 8-byte read at `0x1800001A0` to verify the EXPORT claim properly. Cost: 1 REA call.

## Deliverables

- STATUS: this file (`2026-11-29-F200-exports-STATUS.md`)
- FINAL: [2026-11-29-F200-exports.md](2026-11-29-F200-exports.md)

## Parent fork action required

1. Spawn **F200b** (8-byte read @ `0x1800001A0`) to actually verify F178.
2. Update master index to flag F200 as scope-failure-but-useful-side-finding.
3. Do NOT propagate the "F178 refuted" claim from this fork's earlier STATUS draft — that was incorrect and has been retracted.
