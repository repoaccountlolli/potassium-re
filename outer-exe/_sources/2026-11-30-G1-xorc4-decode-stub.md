# G1: XOR-C4 decode stub in outer Potassium.exe — NOT FOUND (tooling blocked)

Target: `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe`, 28,502,528 bytes, SHA256 `f598bb944f5b83171dddd29e2633c1be0e37c9e9b1ae7d22d41d4843897259d1`, format pe, x86_64 (confirmed by `open_binary`).

## Result

NOT FOUND. No VA, no bytes, no disasm cited. The REA session never served analysis of the outer EXE.

## What was tried

1. `mcp__rea__open_binary` on the EXE path — returned identity above (sha matches).
2. `mcp__rea__search_strings` literal `src\injector.rs` — `provider_timeout` wrapped as `resource_constraint` (response over 10 MiB budget). Repeated with `injector.rs` and `detail=summary` — same failure.
3. `mcp__rea__search_bytes` for ASCII `src\injector.rs` (`73 72 63 5C 69 6E 6A 65 63 74 6F 72 2E 72 73`) — ran, but against a DIFFERENT binary: `Potassium.dll`, sha256 `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233`, path `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll`. Zero matches over 5,375,288 bytes. This is a DLL result, not evidence about the EXE.
4. `mcp__rea__list_segments` — also returned the DLL's segment table (`.text` 0x180001000-0x1803eae00, `.rdata` 0x1803eb000-0x1804dd800, image base 0x180000000) on the first open. After close + reopen the call timed out (`provider_timeout`, same 10 MiB response overflow).
5. `mcp__rea__read_bytes` at 0x140000000 — `target_unavailable`, no app open. The EXE session did not stay bound.

## Ruled out

- Nothing about the EXE's `.text` was examined. No candidate loop was ruled in or out.
- The `search_bytes` zero-hit is a DLL fact only. Do not cite it as absence in the EXE.
- The F292 anchor VA (`0x015797xx`) was NOT checked. It was not read this session.

## Blocker and next step

REA's Ghidra provider cannot complete analysis of the 27 MiB EXE within the MCP response budget, and the first open bound to the wrong target (the DLL). Options, not yet attempted:
- Restart the REA process with a larger receive buffer / longer provider deadline, then re-open the EXE.
- Use `mcp__rea__export_evidence_bundle` on the retained evidence ids (`ev_d0699021…`, `ev_5a7e58a5…`, `ev_224603371…`) to get the full error text.
- Fallback: a byte-level scan with a local script (Python `pefile` on the EXE file) for `80 3? C4`, `34 C4`, and `66 0F EF` patterns in `.text`, plus `.rdata` search for 16 x `C4` broadcast constants. This bypasses REA entirely.
