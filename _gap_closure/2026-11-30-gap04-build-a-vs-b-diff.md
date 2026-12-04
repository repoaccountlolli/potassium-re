# GAP-04: Potassium.dll Build A vs Build B diff

Date: 2026-11-30
Scope: byte-level comparison of two Potassium.dll builds. Gap-list item (4) from `Potassium-RE/2026-11-30-gap-list.md`.

## Targets

| | Build A | Build B |
|---|---|---|
| Path | `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll` | `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\bin\Potassium.dll` |
| SHA256 | `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233` | `2f7e7a1ca9642aab078be25a04d93fd527fef2310c8f9417863b88e96d2ac0a5` |
| File size | 10,548,736 | 10,582,016 (+33,280) |
| PE TimeDateStamp (UTC) | `1794438009` = 2026-11-11 23:00:09 | `1795045932` = 2026-11-18 23:52:12 |
| File mtime (local) | Nov 12 18:26 | Nov 29 08:41 |

Note on dates: the task brief calls B the "Nov 29 build". The PE link timestamp is 2026-11-18, and Nov 29 is the file mtime (copy time). A's link timestamp (Nov 11) matches the "Nov 12" label. Treat B as linked 2026-11-18 unless another source says otherwise.

Machine 0x8664 (x86-64) and ImageBase 0x180000000 are identical in both. Checksum is 0 in both.

## Section table (byte-cited from PE section headers, pefile)

| Section | VSZ A | VSZ B | dVSZ | RAW A | RAW B | dRAW |
|---|---|---|---|---|---|---|
| .text | 0x3E9C41 | 0x3F0A61 | +28,192 | 0x3E9E00 | 0x3F0C00 | **+28,160** |
| .rdata | 0xF2748 | 0xF3836 | +4,334 | 0xF2800 | 0xF3A00 | **+4,608** |
| .data | 0x1B0E8 | 0x1B098 | -80 | 0xBA00 | 0xBA00 | 0 |
| .pdata | 0x20A84 | 0x20DB4 | +816 | 0x20C00 | 0x20E00 | **+512** |
| .rsrc | 0xF8 | 0xF8 | 0 | 0x200 | 0x200 | 0 |
| .reloc | 0x6338 | 0x6308 | -48 | 0x6400 | 0x6400 | 0 |

Header fields:

| Field | A | B |
|---|---|---|
| SizeOfImage | 0x523000 | 0x52B000 (+0x8000) |
| SizeOfCode | 0x3E9E00 | 0x3F0C00 (+0x6E00) |
| SizeOfInitializedData | 0x134C00 | 0x136000 (+0x1400) |
| SizeOfHeaders | 0x400 | 0x400 |
| NumberOfSections | 6 | 6 |
| DllCharacteristics | 0x160 | 0x160 |

Raw-size delta check: 28,160 + 4,608 + 512 + 0 + 0 + 0 = **33,280**. This equals the file-size delta exactly. The whole +33,280 is accounted for by three sections.

## Section content hashes (first 16 hex of SHA256 over raw bytes)

| Section | A | B | Same? |
|---|---|---|---|
| .text | daca45fbe9b95960 | f624c6672f666ef4 | DIFF |
| .rdata | ef6aa2f201b18520 | 10ae40a963045ec5 | DIFF |
| .data | 010950d9a72348a1 | dbfda6726fdda227 | DIFF |
| .pdata | daed0675b21e5827 | f008868572bc8b10 | DIFF |
| .rsrc | ad3edcc70edf85a0 | afd381a05486bb83 | DIFF |
| .reloc | 3bd32859debdf0f5 | d162b2b857c75112 | DIFF |

## Import / export surface

| Metric | A | B |
|---|---|---|
| Import directory DLLs (pefile) | 0 | 0 |
| Imported functions (pefile) | 0 | 0 |
| Delay-import descriptors | 0 | 0 |
| Export directory | absent | absent |
| IMPHASH | none (no import table) | none (no import table) |

IMPHASH comparison is N/A for both. Neither build has an import directory, so there is no IMPHASH to compare. This matches the XOR-C4 IAT model (APIs resolved at runtime, not via the import table). The export count in the memory notes ("1 export") is not what pefile reports. Both builds have no export directory. Not resolved here, see gaps.

Resource directory: 1 leaf in both (RSRC_DIR size 248 both). `.rsrc` raw bytes differ in exactly 2 bytes, offsets 0x49-0x4A in the section:

- A: `b0 51` (little-endian 0x51B0)
- B: `30 52` (little-endian 0x5230)

The `.rsrc` section VA moved from 0x51B000 (A) to 0x523000 (B). These two bytes look like a stored RVA low-word tracking that move. Not decoded further. Verdict on version info: not changed in size, and only the two bytes above differ.

## Function table (.pdata RUNTIME_FUNCTION, 12-byte entries, byte-cited from the exception directory)

| Metric | A | B | Delta |
|---|---|---|---|
| RUNTIME_FUNCTION entries | 11,147 | 11,215 | **+68** |
| Sum of function body bytes (End-Begin) | 3,869,880 | 3,897,069 | **+27,189** |
| Begin/End pairs shared exactly | - | - | 58 |
| Pairs only in A | 11,089 | - | - |
| Pairs only in B | - | 11,157 | - |

Interpretation: the exact (begin, end) pair match is 58 out of ~11,150. Almost every function moved. B's functions sit at the same relative order but shifted by small RVA offsets (for example A `0xBF30` vs B `0xBF10`, a -0x20 shift). So a positional diff is not meaningful. Two comparisons that do survive the shift:

- Size multiset: 504 sizes only in B, 436 sizes only in A. Net +68 functions, consistent with the entry count.
- Largest function: 248,834 bytes in both (A RVA 0x1A840, B RVA 0x19EC0). Same size, moved -0x980. This is the biggest function in both builds.

Per-64KB bucket counts of function starts are spread across the whole `.text` range (0x0 to 0x3F0000 in both). No single bucket absorbs the growth. The largest single bucket gap is at 0x3E0000 (B 685 starts vs A 404 in the bucket list) and at 0x3D0000 (B 257 vs A 523). That pattern suggests a larger function cluster near the end of `.text` in B, but this is not verified against bytes. Not verified.

Identifying specific new procedures: not done. Ghidra-based procedure lookup failed (see REA section). Procedure identity by bytes would need either REA or a disassembler, neither of which ran successfully.

## Relocation directory

| Metric | A | B | Delta |
|---|---|---|---|
| Reloc blocks (pages) | 83 | 84 | +1 |
| Total reloc entries (all types) | 12,368 | 12,340 | -28 |
| DIR64 (type 10) entries | 12,328 | 12,299 | **-29** |

The DIR64 count drops while `.text` grows. Fewer absolute pointers in B. The `.data` section differs by 36,867 bytes of 47,616 (77%). That is consistent with absolute pointers in `.data` moving with the layout, but this is not verified. Not verified.

## Caesar RTTI marker count (`@Qzfz@@`)

Measured by raw byte count over the whole file (`bytes.count`), not by REA string search:

| Build | `@Qzfz@@` raw count | `Qzfz` raw count |
|---|---|---|
| A | **88** | 88 |
| B | **87** | 87 |

Delta: **-1**. The brief expected about 70 per F246. Measured 88 in A, so the F246 figure is stale or counted differently. Use the raw count above.

REA string search on A for `@Qzfz@@` returned 1 Ghidra string row (`row_count 1`, `discovery_coverage unknown`). That is a count of Ghidra string objects, not occurrences. It is not comparable with the raw count and was not used.

Caesar TD entries in `.rdata`: the -1 in RTTI markers is the only TD-level signal measured. `.rdata` grew +4,608 raw bytes. That growth is not attributed to Caesar TDs, because the Caesar marker count went down, not up.

## REA session results

REA was used for Build A up to the point it stopped responding. Results:

| REA call | Result |
|---|---|
| `open_binary` A | OK, sha256 matches |
| `inspect_pe_imports` A | Failed: 257 descriptors exceed default 256. Retry with `max_dlls=1024` hung for 1800 s, aborted by MCP idle timeout. |
| `inspect_binary_layout` A | `capability_unavailable`: pwntools profile supports Linux x64 only. Not usable on PE. |
| `list_segments` A | Response exceeded the 10 MiB MCP budget. Error retained as `ev_450522266a5e9ff633e75fcaaa49a18e7eff1f1d7681ad6019a5a4417d067e42`. |
| `search_strings` `@Qzfz@@` A | OK (1 Ghidra string row, see above). |
| `list_procedures` A (summary and complete) | Failed: Ghidra startup deadline 900 s elapsed. The diagnostics show the Ghidra run admitted `C:\Users\dasti\AppData\Local\Roblox\Versions\version-2c6fd5e09aaf4cfa\RobloxPlayerBeta.exe` (sha256 `dfdae080...`), not `Potassium.dll`. This needs investigation before any REA result is trusted. |
| `close_binary` A | Hung, aborted after 1800 s idle. |
| `open_binary` B, `inspect_pe_imports` B, `list_procedures` B | Not run. REA was unresponsive after `close_binary` hung. |

Because of these failures, the REA-based steps (list_procedures counts for both builds, resolve_containing_procedure on the A to B boundary, read_bytes spot-checks) were not completed. Every number above comes from `pefile` plus raw byte counts and hashes, which the byte-cite rule allows.

Byte-cite sources for this report:
- `pefile 2024.8.26`, run with `python -I` on the two DLLs (read-only).
- Scripts in `C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\`: `pe_stats.py`, `pdata_diff.py`, `cnt.py`.

## Verdict: where did +33,280 go

Split by section (raw bytes):

- `.text`: +28,160 (84.6%)
- `.rdata`: +4,608 (13.8%)
- `.pdata`: +512 (1.5%)
- all other sections: 0

Within `.text`: the growth is spread across the whole range, not one function. Function-body bytes grew +27,189 across +68 functions. No single function explains the growth. Largest function is the same size in both builds.

Verdict: **spread, not one dominant source**. The dominant source is simply the code section. Within it, the change is distributed. Attribution to a specific feature is not verified.

Within `.rdata`: +4,608 raw, not attributed to Caesar TDs (their marker count fell by 1).

## Phase C posture recommendation

Recommendation: **target Build B** as the Phase C base, with a condition.

Why B:
- Newer link timestamp (2026-11-18 vs 2026-11-11).
- More functions (11,215 vs 11,147). Function-body bytes +27,189.
- Caesar RTTI count is nearly the same (87 vs 88, -1).

Condition: B is a superset only by size. The per-function diff is not done (REA could not run list_procedures). Before committing B as the Phase C base, the following must be verified in bytes:
1. Which of the 68 extra functions are the new ones (needs working disassembler).
2. Whether the 36,867 changed `.data` bytes are pointer drift or real state.
3. Whether the 2 `.rsrc` bytes are an RVA low-word (decode the resource data-entry RVA).

Not verified: whether B runs against current Roblox. No behavior tests were done. The recommendation is based on binary structure and timestamps only.

## Gaps and next steps

1. REA Ghidra analysis stalled on this 10.5 MB DLL (900 s startup deadline) and its diagnostics name a Roblox exe. Fix or restart REA, then rerun `list_procedures` on both builds. Raise `ghidra.startup_timeout_ms` above 900000 via `update_analysis_settings` if REA recommends it.
2. `close_binary` hung. Restart REA to release the A session.
3. Confirm the export claim ("1 export" in memory). pefile says the export directory is absent in both builds. Check whether the export lives in a different structure.
4. Decode the 2-byte `.rsrc` change at offset 0x49-0x4A.
5. Gap list item (1) XOR-C4 decode stub and item (2) PEB unlink are unaffected by this diff and remain open.

## Summary

- Total growth +33,280 bytes = `.text` +28,160, `.rdata` +4,608, `.pdata` +512.
- Functions +68, function-body bytes +27,189. Spread across `.text`.
- IMPHASH: N/A in both (no import table).
- Caesar RTTI markers: A 88, B 87 (raw count).
- Recommend B as Phase C base, conditional on the per-function diff and `.data` analysis above. Not verified against runtime.
