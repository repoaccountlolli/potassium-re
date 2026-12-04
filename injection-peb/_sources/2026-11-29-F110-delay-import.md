---
date: 2026-11-29
fork: F110
scope: PE DataDirectory[13] IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll (10,548,736 bytes, SHA256 e3a3338...)
verdict: EMPTY (byte-confirmed, independent of F05)
---

# F110 — delay-load imports

## Verdict

Potassium.dll has **no delay-load import table**. Data directory slot 13 is zero. Reconfirms F05 by reading the raw 8 bytes at the computed file offset + a `pefile` parse_data_directories pass over the DELAY_IMPORT slot.

## Byte evidence

| Field | Value | Source |
|---|---|---|
| `e_lfanew` (DOS → NT headers) | `0x118` | pefile DOS_HEADER |
| OptionalHeader.NumberOfRvaAndSizes layout | PE32+ → 16 DataDirectory slots of 8 B each, starting at `e_lfanew + 24 + 112 = 0x1A0` | PE spec |
| DataDir[13] file offset | `0x118 + 4 + 20 + 112 + 13*8 = 0x208` | computed |
| Raw 8 bytes at 0x208 | `00 00 00 00 00 00 00 00` | direct `fread(f, 8, 0x208)` this session |
| DataDir[13].VirtualAddress | `0x00000000` | raw decode |
| DataDir[13].Size | `0x00000000` | raw decode |
| pefile DD[13].name | `IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT` | pefile |
| pefile DD[13].VirtualAddress / Size | `0x0 / 0x0` | pefile |
| `P.parse_data_directories([IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT])` → `hasattr(P, "DIRECTORY_ENTRY_DELAY_IMPORT")` | `False` | pefile |

Two independent methods (raw `fread` + pefile parse) both return empty.

## Cross-reference

- F05 (`empty-data-dirs`) listed DD[13] among the 8 empty slots at file offset 0x208 — matches byte-for-byte.
- F19 (`windows-api-fingerprint`) enumerated 484 IAT slots across 26 DLLs via classic IMPORT dir (slot 1). Zero via DELAY_IMPORT confirms every late-resolved API in F19 lives OUTSIDE the DELAY_IMPORT scheme — i.e. not MSVC `__delayLoadHelper2`. Any lazy resolution is via GetProcAddress (F19 counted 13 calls, F11 placed the resolver in the external loader, not in `runtime.dll`'s `.text`).

## Phase C implication

Our clone does not need any `/DELAYLOAD:` linker flag. Keep the DELAY_IMPORT slot zero — matches Potassium exactly with no effort.

## Confidence

HIGH. Byte-confirmed via two independent readers, zero contradictions.
