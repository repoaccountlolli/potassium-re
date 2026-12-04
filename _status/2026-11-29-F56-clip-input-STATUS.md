# F56 clipboard + input injection — STATUS

DONE 2026-11-29.

Found 7/9 target APIs in `.rdata` IMPORT hint/name table (XOR-C4'd):
- OpenClipboard, CloseClipboard, EmptyClipboard, GetClipboardData, SetClipboardData → `0x1804dad98..0x1804dade4`
- mouse_event, keybd_event → `0x1804db0e4..0x1804db10e`

Not found: `SendInput`, `IsClipboardFormatAvailable` (plain or XOR-C4). Potassium deliberately uses legacy USER32 input path (keybd_event / mouse_event), not SendInput.

Final report: `2026-11-29-F56-clip-input.md`.
