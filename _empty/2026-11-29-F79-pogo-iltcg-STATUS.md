# F79 POGO + ILTCG decode — STATUS

COMPLETE 2026-11-29. Final deliverable: `2026-11-29-F79-pogo-iltcg.md`.

42 POGO entries byte-decoded (post XOR-C4 of Debug dir). ILTCG = marker-only. No hot/cold split (not PGO'd, only `/LTCG:INCREMENTAL`). `.CRT$XCU` = 29 KB / 3,721 initializer slots (mbedTLS + libcurl + ix + CryptoPP + Luau static ctors). POGO body itself is plaintext — only the Debug *directory* bytes are XOR-C4'd.
