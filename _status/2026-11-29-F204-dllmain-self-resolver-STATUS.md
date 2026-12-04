# F204 STATUS — DllMain self-resolver test
Status: COMPLETE
Started: 2026-11-29
Finished: 2026-11-30
Verdict: HYPOTHESIS FALSIFIED
Report: 2026-11-29-F204-dllmain-self-resolver.md

## One-line result
Potassium.dll's entire on-disk IMPORT dir + OFT + IAT (510 slots) + DLL/API name
strings + TLS dir + TLS CB array are XOR-0xC4 obfuscated. Zero plaintext
bootstrap IAT entries. Zero PEB-walk sites inside DllMain body (0x1803D7050..
0x1803D71D0) or MSVC shell (0x1803D7190..0x1803D71D0). Resolver is NOT a
DllMain self-pass — it is (a) an external manual-mapper that decrypts headers
before/instead of LoadLibraryW, plus (b) 46 distributed inline PEB-walk sites
+ 5 FNV1a-32 seed sites in .text for runtime-time hashed resolution of APIs
deliberately excluded from the static IAT.

## Counts (all byte-cited this session)
- plaintext IAT slots on disk:               0 / 510
- plaintext IMPORT descriptor fields:        0
- plaintext DLL name strings:                0
- plaintext OFT thunks:                      0
- PEB-walk sites in DllMain body:            0
- PEB-walk sites in MSVC DllMain shell:      0
- PEB-walk sites across .text (total):      46
- FNV1a seed 0x811C9DC5 sites in .text:      5
- FNV1a prime 0x01000193 sites in .text:    53
- indirect calls into IAT window:         3002  (of 4153 total `FF 15`)
- indirect jmps  into IAT window:         3452  (of 3495 total `FF 25`)
- IAT touches total:                      6454
- IMPORT DLLs (post-decrypt):               26
- IMPORT named imports (post-decrypt):     484
- IAT slots reserved (post-decrypt):       510  (= IAT_DIR_SIZE 0xFF0)
