# G4: Potassium.dll BUILD-A (Nov 12) vs BUILD-B (Nov 29)

Scope: where the +33,280 byte growth lands, RUNTIME_FUNCTION and RTTI deltas, string deltas.
Method: pefile 2024.8.26 (Python 3.12.10) on the raw files, plus REA `open_binary` / `inspect_pe_imports` on A.

## Binaries

| | BUILD-A | BUILD-B |
|---|---|---|
| Path | `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll` | `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\bin\Potassium.dll` |
| File size | 10,548,736 | 10,582,016 (+33,280) |
| SHA256 | `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233` | `2f7e7a1ca9642aab078be25a04d93fd527fef2310c8f9417863b88e96d2ac0a5` |
| Mtime | Nov 12 18:26 | Nov 29 08:41 |
| ImageBase | 0x180000000 | 0x180000000 |

## Per-section size delta (B - A)

| Section | VSize A | VSize B | dVSize | RawSize A | RawSize B | dRaw | VA A | VA B |
|---|---|---|---|---|---|---|---|---|
| .text | 4,103,233 | 4,131,425 | **+28,192** | 4,103,680 | 4,131,840 | **+28,160** | 0x1000 | 0x1000 |
| .rdata | 993,096 | 997,430 | +4,334 | 993,280 | 997,888 | +4,608 | 0x3eb000 | 0x3f2000 |
| .data | 110,824 | 110,744 | -80 | 47,616 | 47,616 | 0 | 0x4de000 | 0x4e6000 |
| .pdata | 133,764 | 134,580 | +816 | 134,144 | 134,656 | +512 | 0x4fa000 | 0x502000 |
| .rsrc | 248 | 248 | 0 | 512 | 512 | 0 | 0x51b000 | 0x523000 |
| .reloc | 25,400 | 25,352 | -48 | 25,600 | 25,600 | 0 | 0x51c000 | 0x524000 |

Raw-size growth sums to 28,160 + 4,608 + 512 = 33,280, which matches the file-size delta exactly.
Growth location: `.text` carries 85% of the raw growth, `.rdata` 14%, `.pdata` 2%. `.data`, `.rsrc`, `.reloc` do not grow on disk.

## RUNTIME_FUNCTION (.pdata) delta

- A: 11,147 entries. B: 11,215 entries. Net **+68**.
- Summed function body bytes (end - begin): A 3,869,880, B 3,897,069, delta +27,189.
- Begin-RVA set diff: 10,916 begins in B not present in A, 10,848 begins in A not in B. Almost every begin shifted, so this diff is not a real procedure-level diff. The first divergence is near B 0xbf10 vs A 0xbf30. Something was inserted or resized before that point, and every later function moved. Naive RVA matching cannot tell new procedures from moved ones.
- 299 begins match in both builds but have a different end or unwind record.
- **Not done in this scope:** per-procedure content matching (hash bodies, align by content). That is the step that would name the new procedures and their contexts.

## RTTI TypeDescriptor count

- The task premise (TD vftable `0x180435B78` identical across builds) is **false for B**.
- A: `0x180435B78` appears as a pointer value 472 times in `.data`.
- B: the same vftable is at `0x18043CB58` and appears 471 times in `.data`.
- The vftable moved by 0x6FE0 in B. `.rdata` shifted by 0x7000 but the table did not move by the same amount, so the vftable content is not identical in layout. Not decoded further.
- Net TD count: A 472, B 471 (-1). This is the reference-count proxy, not a full TD walk.
- Library-family names: not diffed. The `.?AVtype_info@@` name string was not located in either build by a plain byte search, so the Caesar+5 name-table step is **not completed**.

## String and blob growth

- ASCII runs >= 8 bytes in `.rdata`: A 120, B 115. The string set is essentially unchanged. The only noise differences are non-text byte runs that the regex picked up.
- XOR-C4 blobs: not counted or decoded in this scope.
- Growth location is confirmed (`.text` and `.rdata`). Content of the growth is **not decoded in this scope**. The `.text` growth is code; the `.rdata` growth is +4,608 raw bytes whose contents were not inspected.

## REA status

- A: `open_binary` OK (SHA matches). `inspect_pe_imports` failed at default `max_dlls=256` (257 descriptors). Retry with 4096 produced a 399 KB result saved to the tool-results directory, not parsed further.
- A: `list_segments` OK (Ghidra 12.1.4): `.text` 0x180001000-0x1803eae00, `.rdata` 0x1803eb000-0x1804dd800, `.data` 0x1804de000-0x1804f90e8, `.pdata` 0x1804fa000-0x18051ac00, `.reloc` 0x18051c000-0x180522400.
- B: `open_binary` OK. `list_segments` failed with `provider_timeout` and the error exceeded the 10 MiB response budget. `list_procedures` returned `target_unavailable`. REA is not usable on B in this environment. `inspect_binary_layout` is ELF-only and does not apply to these PE files.
- Both REA sessions were closed.

## Recommendation

- Target **BUILD-B (Nov 29)** for Phase C. It is the newer posture. It carries the +68 RUNTIME_FUNCTION entries and the +28 KB `.text` growth, and its `.rdata` layout is the one that matches the current build.
- Before committing to B, do the per-procedure content diff (step 8 of the G4 brief) and the XOR-C4 blob decode. Neither was done here. The growth location is known, the growth content is not.

## Summary

`.text` grew most: +28,192 VSize / +28,160 raw bytes (+68 RUNTIME_FUNCTION entries), with `.rdata` +4,608 raw second.
