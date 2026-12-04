# F86 pipes/mailslots — STATUS

COMPLETE 2026-11-30 (fork F86)

Verdict: no pipe/mailslot IPC in Potassium.dll at rest. 7 byte-searches across all encodings (ASCII plain, ASCII XOR-C4, UTF-16LE XOR-C4) returned 0 matches on full image (5.37 MB mapped). Cross-confirmed with F19 (no pipe APIs in 484-slot IAT) and F14 (no pipe vocabulary in UNC-vocab scan).

Final: `2026-11-29-F86-pipes.md`.
