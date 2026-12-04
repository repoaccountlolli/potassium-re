# gap-05: Caesar+5 RTTI skip rule (Potassium.dll)

Date: 2026-11-30
Target: `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll`
SHA256: `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233` (10,548,736 bytes, verified this session)
Image base: 0x180000000. Scanned segment: `.data` (VA 0x1804de000 to 0x1804f90e8). All 478 TD names sit in 0x1804e0010 to 0x1804e9820.

## Verdict

**The selection rule is not a library, namespace, or address rule.** The Caesar-skip partition is per TD and cannot be derived from RTTI names alone. Two concrete counter-examples kill the "nlohmann stays plain" premise in F202:

- nlohmann `json_abi_v3_12_0` is plain (2 TDs, e.g. 0x1804e3f60 `parse_error`, 0x1804e4f20 `exception`).
- nlohmann `json_abi_v8_67_5` is Caesar-encoded (4 identifier-shifted TDs, e.g. 0x1804e0d70 `invalid_iterator`, plus 1 full-shift TD 0x1804e0d20 `type_error`).

std is split the same way: 11 plain (exception family), 63 identifier-shifted, 1 full-shift (0x1804e0668 `bad_weak_ptr`). Plain and encoded interleave inside one address block, so address range is not the discriminator either. Phase C cannot be given a verified selection rule from this data. The instruction below replicates the observed binary, not a derived rule.

## Method and deviations from the requested REA steps

- Steps 1-3: `open_binary` succeeded (sha matches). `list_segments` succeeded. `search_bytes` for `2E 3F 41 56` over all of `.data` timed out (1800 s, no response). `search_bytes` for `2E 3F 46 41` over all of `.data` exceeded the 10 MiB MCP response budget (the error body was the Ghidra log). Small windows (24 KB) worked for the Caesar pattern; the window at 0x1804e4000 to 0x1804ea000 failed with Ghidra startup-deadline timeout (900000 ms). Its retained diagnostic named `RobloxPlayerBeta.exe` as the target path, not this DLL, so no REA output from that run is used here.
- Steps 4-5 substituted: byte scan done with `pefile` + Python 3.12 (`-I`) over the target file on disk (whole file, so `.data` is covered), `scratchpad\scan_td.py`. The scan read the same file whose SHA256 is verified above; I did not hash a separate copy. Each hit: `.?AV`/`.?AU` (plain) or `.?FA`/`.?FZ` (Caesar-shifted prefix) followed by a NUL-terminated name up to 1024 bytes. Decode = letters -5 mod 26, non-letters untouched.
- Step 8 (namespace check) and step 9 (per-library suffix) done from the decoded names. Decode table in `scratchpad\td_final.json`.
- Steps 6-7 done from the scan output (table below and the address analysis).
- `close_binary` returned `result: null` (session closed).

Cross-check: REA window hits for `.?FA` at 0x1804e0678, 0x1804e06e0, 0x1804e0720, 0x1804e0cd0, 0x1804e0d30, 0x1804e0e30, 0x1804e0ea0, 0x1804e0f00, 0x1804e0f90, 0x1804e1090, 0x1804e1180, 0x1804e11d0, 0x1804e1210, 0x1804e1250, 0x1804e12a0 all map to TD VAs (name VA minus 0x10) in the table below. Two of them (TD 0x1804e0f80, 0x1804e1080) were missed by the first scan because the name reader window was 128 bytes; fixed to 1024, matches REA.

## Totals (478 TDs in `.data`)

| Class | Count | Notes |
|---|---|---|
| Plain prefix `.?AV`/`.?AU`, plain identifiers | 13 | std exception family (11), nlohmann v3.12.0 (2) |
| Plain prefix, identifiers Caesar-shifted | 449 | prefix untouched, identifiers shifted |
| Full-shift prefix `.?FA`/`.?FZ`, whole name shifted | 16 | prefix also shifted |

## Library classification (decoded outermost namespace)

| Library | Identifiers encoded? | Namespace pattern (raw) | Decoded | Count | Sample VA |
|---|---|---|---|---|---|
| CryptoPP | yes (prefix plain) | `@HwduytUU@@` | `@CryptoPP@@` | 269 | 0x1804e0010 `.?AVBERDecodeErr@CryptoPP@@` |
| CryptoPP | yes (full-shift) | `@HwduytUU@@` | `@CryptoPP@@` | 1 | 0x1804e1290 `.?FABfqpjw@GdyjVzjzj@HwduytUU@@` |
| Luau | yes | `@Qzfz@@` | `@Luau@@` | 82 | 0x1804e0738 `.?AVCompileError@Luau@@` |
| Luau | yes (full-shift) | `@Qzfz@@` | `@Luau@@` | 2 | 0x1804e0710 `.?FAUfwxjJwwtw@Qzfz@@` |
| std | identifiers plain | `@std@@` | `@std@@` | 11 | 0x1804e04b8 `.?AVbad_alloc@std@@` |
| std | identifiers encoded | `@xyi@@` | `@std@@` | 63 | 0x1804e0160 `.?AV?$basic_string@DU?$char_traits@D@std@@...` |
| std | full-shift | `@xyi@@` | `@std@@` | 1 | 0x1804e0668 `.?FAgfi_bjfp_uyw@xyi@@` |
| nlohmann v3.12.0 | plain | `@json_abi_v3_12_0@nlohmann@@` | same | 2 | 0x1804e3f60 `.?AVparse_error@detail@json_abi_v3_12_0@nlohmann@@` |
| nlohmann v8.67.5 | yes | `@ijyfnq@oxts_fgn_a8_67_5@sqtmrfss@@` | `@detail@json_abi_v8_67_5@nlohmann@@` | 4 | 0x1804e0d70 `.?AVnsafqni_nyjwfytw@ijyfnq@...sqtmrfss@@` |
| nlohmann v8.67.5 | full-shift | same | same | 1 | 0x1804e0d20 `.?FAyduj_jwwtw@ijyfnq@...sqtmrfss@@` |
| Drawing (DrawingAPI) | yes | `@IwfbnslFUN@@` | `@DrawingAPI@@` | 10 | 0x1804e8d78 `.?AVBaseType@DrawingAPI@@` (shifted) |
| Drawing (ImmediateDrawingAPI) | yes | `@NrrjinfyjIwfbnslFUN@@` | `@ImmediateDrawingAPI@@` | 7 | (block 0x1804e8f58 onward) |
| ix (WebSocket) | yes | `@nc@@` | `@ix@@` | 4 | 0x1804e0690 `.?AV<lambda_6>@?1??run@WebSocket@ix@@...` |
| lambda wrappers | yes / full-shift | `@?6???`, `@?6??` | enclosing scope varies | 13 | 0x1804e06d0 (full-shift) |
| Misc. (custom_exception, winreg, type_info, StdRandomDeviceRNG, RobloxEncoder) | yes | various | various | 5 | 0x1804e0760 `.?AVhzxytr_jchjuynts@@` -> `custom_exception` |

Notes on the table: the `lambda` row counts are lambda TDs grouped by their enclosing namespace token; the `Z`/`XZ`/`QEAAXXZ` tokens in the classifier output are the MSVC lambda-signature tail, not libraries. Plain `std` (11) are exactly the exception and error_category names; encoded `std` (63) and full-shift `std` (1) are STL templates and bad_weak_ptr.

## Address analysis (step 7)

Encoded and plain TDs interleave in the same block. Example order from low VA:

- 0x1804e04b8 plain `bad_alloc`, 0x1804e04e0 plain `exception`, 0x1804e0508 plain `bad_array_new_length`, 0x1804e0560 plain `bad_cast`
- 0x1804e0668 full-shift `bad_weak_ptr`, 0x1804e06d0 full-shift lambda (ix::WebSocket), 0x1804e0710 full-shift `Luau::ParseError`
- 0x1804e0738 shifted `Luau::CompileError`, 0x1804e0760 shifted `custom_exception`
- 0x1804e0788 plain `runtime_error`, 0x1804e07b0 plain `system_error`, 0x1804e07d8 plain `filesystem_error`, 0x1804e0810 plain `_System_error`
- 0x1804e0d20 full-shift nlohmann v8 `type_error`, 0x1804e0d70 shifted nlohmann v8 `invalid_iterator`
- 0x1804e1290 full-shift CryptoPP `Walker`
- 0x1804e37e0 plain `error_category`, 0x1804e3810 plain `_System_error_category`, 0x1804e3848 plain `_Generic_error_category`
- 0x1804e3f60 plain nlohmann v3.12.0 `parse_error`, 0x1804e4f20 plain nlohmann v3.12.0 `exception`

No address range is pure plain or pure encoded.

## Namespace test (step 8)

Not all plain TDs are `@nlohmann@@`, and not all nlohmann TDs are plain. nlohmann appears in both forms by ABI tag (v3.12.0 plain, v8.67.5 encoded). std appears in all three forms. The namespace alone does not determine the form.

## Rule statement

- No verified selection rule. Rejected hypotheses: library allow-list (nlohmann and std each on both sides), namespace match (same), address range (interleaved), prefix form (full-shift and identifier-only share libraries).
- Observed partition (complete, verified over all 478 TDs): the only unshifted identifiers are the 11 std exception/error types and the 2 nlohmann v3.12.0 exception types. Every other identifier is shifted. 16 TDs also shift the `.?AV`/`.?AU` prefix.
- Not verified and not tested: object-file / translation-unit grouping, whether the unshifted set is what the non-obfuscated part of the binary references. Next test: for each TD, locate its `RTTICompleteObjectLocator` (x64 COL: pTypeDescriptor is a 32-bit RVA at offset 0x0C), then the vtable whose `[-1]` points at that COL, then the code region of the vtable's virtual functions. Group TDs by that code region and check whether the plain/shifted split is constant per group.

## Phase C instruction

Do not implement a derived rule yet. To replicate the observed binary:

1. Identifier-shift (letters -5 mod 26, keep prefix `.?AV`/`.?AU`) every TD name EXCEPT these 13 literals (leave plain): `.?AVbad_alloc@std@@`, `.?AVexception@std@@`, `.?AVbad_array_new_length@std@@`, `.?AVbad_cast@std@@`, `.?AVruntime_error@std@@`, `.?AVsystem_error@std@@`, `.?AVfilesystem_error@filesystem@std@@`, `.?AV_System_error@std@@`, `.?AVerror_category@std@@`, `.?AV_System_error_category@std@@`, `.?AV_Generic_error_category@std@@`, `.?AVparse_error@detail@json_abi_v3_12_0@nlohmann@@`, `.?AVexception@detail@json_abi_v3_12_0@nlohmann@@`.
2. For these 16 TDs, shift the whole name including prefix (`.?AV`->`.?FA`, `.?AU`->`.?FZ`): 0x1804e0668, 0x1804e06d0, 0x1804e0710, 0x1804e0cc0, 0x1804e0d20, 0x1804e0e20, 0x1804e0e90, 0x1804e0ef0, 0x1804e0f80, 0x1804e1080, 0x1804e1170, 0x1804e11c0, 0x1804e1200, 0x1804e1240, 0x1804e1290, 0x1804e36b0. Trigger for this mode is not known.
3. Selection beyond the lists above is not derived. Do not generalise from library names.

## Corrections to prior notes

- F202 premise "nlohmann JSON RTTI stays PLAIN" is wrong. nlohmann v8.67.5 is encoded (5 TDs); only v3.12.0 (2 TDs) is plain.
- Plain/encoded is not a per-library property. Update F212/gap-list accordingly.

## Next steps

1. Reopen REA with a higher startup deadline (`REA_GHIDRA_STARTUP_TIMEOUT_MS`) and a 10 MiB-safe window to re-verify the `search_bytes` result; REA's `.data` Caesar windows gave the same 15 `.?FA` hits in 0x1804e0000-0x1804e1300 as the file scan.
2. Run the COL/vtable grouping test above to see if TU grouping explains the split.
3. Report the REA diagnostic that named `RobloxPlayerBeta.exe` as the target during the timed-out run: a session-binding anomaly worth checking before any further REA use.
