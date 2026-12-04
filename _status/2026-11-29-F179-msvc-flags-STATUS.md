---
fork: F179
status: COMPLETE
date: 2026-11-29
scope: MSVC cl.exe + link.exe flags inferred from byte evidence
---

# F179 STATUS: COMPLETE

Deliverable: `2026-11-29-F179-msvc-flags.md`

## Key findings (byte-cited this session)

1. **Linker = MSVC link.exe 14.51** (VS2022 17.14+). Rich header shows multi-toolset build: third-party libs (libcurl/mbedTLS/CryptoPP) VS2022 17.5-17.10, Potassium TUs + final link VS2022 17.14+. Reconciles F120 vs F61.
2. **DllCharacteristics 0x0160**: `/DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /DLL /LARGEADDRESSAWARE`. NO `/guard:cf` in header. NO `/INTEGRITYCHECK`.
3. **`/GS` ON** (4th confirmation): SecurityCookie VA = 0x1804DECC0 + 585 `__GSHandlerCheck_SEH` + 46 `__security_check_cookie`.
4. **`/guard:cf` compile-time ON, link-time SCRUBBED**: GuardFlags = 0x100 (CF_INSTRUMENTED) but DllCharacteristics bit 0x4000 cleared + GuardCFFunctionTable XOR-C4'd to garbage. Phase C: match this pattern.
5. **`/EHsc`** confirmed via `__CxxFrameHandler4` (FH4 format, MSVC 17.5+ default).
6. **`/MD`** (dynamic UCRT) — entry point = canonical `_DllMainCRTStartup` wrapper, F72 UCRT malloc confirmed.
7. **`/O2 /Ob2 /GL /LTCG /Gy /Gw`** — cross-TU inlining, COMDAT folding, data separation all present.
8. **No `/arch:*` flag** — SSE2 baseline + runtime AVX/AVX2 dispatch via CRT `__cpu_features_init` (2 XGETBV). No BMI2.
9. **`/fp:precise`** (F94 confirmed — no FP approximations).

## Phase C correction for pivot plan §2

Current plan: "Remove via `/GS-`" + no `/guard:cf`.

**Correct recipe: keep `/GS` ON, keep `/guard:cf` ON at compile, run post-link scrub pass that:**
- XOR-0xC4 LoadConfig + IMPORT desc + Debug dir + TLS dir
- Clear `DllCharacteristics & 0x4000`
- Clear `GuardCFFunctionTable` + `GuardCFFunctionCount`

## No commits. Binary not persistently opened. Pure pefile read-only.
