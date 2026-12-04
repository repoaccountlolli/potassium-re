# R4-10: rmcp 5-tool metadata, schemas, error paths (outer Potassium.exe)

Target: `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe`, SHA256 `f598bb944f5b83171dddd29e2633c1be0e37c9e9b1ae7d22d41d4843897259d1`, 28,502,528 B. ImageBase `0x140000000`.
Tools: pefile 2024.8.26, capstone 5.0.7, python. No REA, no execution. Static only.
Scratch: `C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\r4\` (`raw.py`, `fnrefs.py`, `brute.py`, `xref.py`, `fat.py`).

## 0. Bottom line

| Question | Answer | Status |
|---|---|---|
| Verbatim `inputSchema` JSON in .rdata | NOT PRESENT. Zero hits for `"type":"object"`, `"properties"`, `"$schema"`, `"inputSchema"`, `"outputSchema"`, `"additionalProperties"`. Schemas are built at runtime by schemars (rmcp 2.2.0 `Parameters<T>` / `Json<T>`). | BYTE-VERIFIED (absence) |
| Verbatim `outputSchema` JSON in .rdata | NOT PRESENT (same reason). | BYTE-VERIFIED (absence) |
| Verbatim per-tool description strings | PRESENT for all 5 tools. Full text in §2. `clear_console` description FOUND (R3-8 missed it). | BYTE-VERIFIED |
| Field doc strings (schemars `description`) | PRESENT, verbatim, §3. | BYTE-VERIFIED (text); field-to-doc mapping partly INFERRED (marked) |
| Field-name literals | PARTLY. `after_cursor`, `pid`, `limit`, `wait_ms`, `source` located as one blob. Output field names located for 4 output types. TabsInput field names NOT located as literals. | BYTE-VERIFIED where marked |
| Handler VAs | NOT RESOLVED. R3-8 attributions for `list_clients` / `read_console` / `execute_script` (`0x1402eee80`, `0x1402eefc0`, `0x1402ef270`) are REFUTED (they reference rmcp SSE/drain strings, §6). | REFUTED / OPEN |
| Error paths | Strings located for all 5 tools (§5). Code sites that emit them NOT resolved. | BYTE-VERIFIED (strings) |
| Rate limiting | NO rate-limit / throttle / cooldown / Retry-After string tied to MCP. Only documented caps (read `limit` default 200 max 1000; `wait_ms` max 30000). §7. | BYTE-VERIFIED (absence of strings) |

Why the xref is hard: 0 absolute 64-bit pointers to any tool literal exist in the file (checked for all 24 literal starts). 0 `rip`-relative `lea` hits land on a tool-name start. Desc text is referenced by `lea` only to mid-string suffix fragments (schemars doc slices), so exact-start xref finds nothing. Attribution therefore needs a call-graph walk from the rmcp router, not a string xref. Not done in this pass.

## 1. Tool registry shape (rmcp 2.2.0)

Byte-cited .rdata strings (VAs §2-§4):
- Tool-attribute builder format: `Invalid input schema for \`` (0x141573cec, 26 B) and `Invalid output schema for Result<Json<` (0x141573d4d) / `Invalid output schema for Json<` (0x141573e2c). These are the rmcp `#[tool]` macro panic/err texts when the derived schema is not an object.
- `rmcp::handler::server::wrapper::parameters::Parameters<potassium_tauri_lib::mcp::TabsInput>` (0x141573c90), `...Parameters<potassium_tauri_lib::mcp::ExecuteScriptInput>` (inside 0x141574098 block), `...Parameters<potassium_tauri_lib::mcp::ReadConsoleInput>` (inside 0x141573e70 block). No `Parameters<>` entry in the `list_clients` or `clear_console` blocks: those two tools take no input.
- rmcp router error: `tool not found` (0x14157500c, 14 B). Source `rmcp-2.2.0\src\handler\server\router\tool.rs` (0x141574f8c / 0x141574f92 path strings).
- rmcp protocol version `2026-07-28` (0x141575110, 10 B). Stated in r3-08 §4.

Output type names (blob 0x141581880, 366 B, verbatim):
`uri_lib::ws::ConsoleEntry`, `potassium_tauri_lib::mcp::TabInfo`, `potassium_tauri_lib::mcp::TabAction`, `potassium_tauri_lib::mcp::ClientInfo`, `potassium_tauri_lib::mcp::TabsOutput`, `potassium_tauri_lib::mcp::ListClientsOutput`, `potassium_tauri_lib::mcp::ReadConsoleOutput`, `potassium_tauri_lib::mcp::ClearConsoleOutput`, `potassium_tauri_lib::mcp::ExecuteScriptOutput`.

Input type names: `TabsInput` (0x141573ce1 / 0x14157463a), `ExecuteScriptInput` (0x141574179), `ReadConsoleInput` (0x141573f57). `ListClientsInput` and `ClearConsoleInput` do not appear.

## 2. Tool names and description strings (verbatim)

Lengths are exact (printable-run extraction, NUL-free, bounded by the next non-text byte). The description string is immediately followed in .rdata by the tool name, then the type-name block.

### 2.1 `tabs`

- Description VA `0x141573bef`, length 139 B. BYTE-VERIFIED.
  > Work with the editor tabs open in Potassium: list them, read or replace a tab's text, open a new script tab, switch to a tab, or close one.
- Name literal: `tabs` (4 B). NOT UNIQUELY LOCATED. Candidates `0x1415737c1` (inside `...struct TabsOutput` / `tabs` / `tab` / `messages` / `tokens` / `percents` blob) and `0x141573c04` (inside the description text, so not the name). Treat `0x1415737c1` as UNVERIFIED.
- Input type: `TabsInput` (0x141573ce1). Output type: `TabsOutput` (0x1415737b7 / 0x141573d42).

### 2.2 `list_clients`

- Description VA `0x141573d7e`, length 118 B. BYTE-VERIFIED.
  > List every currently connected and authenticated Potassium client. Call this before choosing a PID for execute_script.
- Name VA `0x141573df4`, `list_clients` (12 B). BYTE-VERIFIED (exact string, preceded by `...execute_script.`; the byte at `0x141573df3` is `.`).
- Input: none. Output: `ListClientsOutput` (type-name blob, §1).

### 2.3 `execute_script`

- Description VA `0x141574098`, length 130 B. BYTE-VERIFIED.
  > Execute Luau source on one connected Potassium client or all clients. Returns a console cursor for a subsequent read_console call.
- Name VA `0x14157411a`, `execute_script` (14 B). BYTE-VERIFIED.
- Input: `ExecuteScriptInput` (0x141574179). Output: `ExecuteScriptOutput` (0x1415741c2 / 0x14157430f).

### 2.4 `read_console`

- Description VA `0x141573e70`, length 138 B. BYTE-VERIFIED.
  > Read captured console output. Pass after_cursor from execute_script and optionally wait_ms to wait briefly for asynchronous script output.
- Name VA `0x141573efa`, `read_console` (12 B). BYTE-VERIFIED.
- Input: `ReadConsoleInput` (0x141573f57). Output: `ReadConsoleOutput` (0x141573f82 / 0x1415742b6).

### 2.5 `clear_console` (R3-8 gap, now closed)

- Description VA `0x141573f93`, length 176 B. BYTE-VERIFIED.
  > Clear Potassium's console: the history read_console returns and the console panel in the app. Cursors keep counting up, so a cursor taken earlier still works with read_console.
- Name VA `0x141574043`, `clear_console` (13 B). BYTE-VERIFIED.
- Input: none. Output: `ClearConsoleOutput` (0x14157406a / 0x1415742ef).

## 3. Field doc strings (schemars `description`) and field names

Doc text is stored with no separators; boundaries below are sentence and field boundaries as written in the source doc comments. The leading key `description` (0x141574368) is the schemars JSON key literal.

### 3.1 TabsInput (block 0x141574368, 519 B; continuation 0x141574438 / 0x141574447 / 0x1415744bf)

Verbatim:
- `action` (TabAction enum) doc, VA 0x141574368:
  > list returns every open tab. read returns one tab's text. open creates a new script tab and switches to it. write replaces a tab's whole text. activate switches to a tab. close closes a tab, and refuses one with unsaved changes.
- `id` doc (INFERRED field name, see below), VA ~0x141574368+length of previous:
  > The tab to act on, as returned by list or open. Required for read, write, activate and close.
- `name` doc (INFERRED field name), VA ~0x141574447 region:
  > open only: the new tab's name, for example esp.luau. Defaults to the next Untitled name.
- `content` doc (INFERRED field name), VA 0x141574537 (suffix slice, referenced by code at 0x1402f7e92 and 0x1402f8281):
  > open: the new tab's text, defaulting to the starter script. write: the tab's full replacement text.

Enum variants for TabAction: `list`, `read`, `open`, `write`, `activate`, `close` (blob 0x1415738d8, after `requireLiteralLeadingDot` / `role`). BYTE-VERIFIED as strings; that they are the serde variant names of `TabAction` is INFERRED from the enum-name adjacency.

Field-name status: `id`, `name`, `content` are INFERRED. Supporting evidence: tabs error strings say `This action needs the tab's id.` and `write needs content, the tab's full new text.` (0x1415741f8). No standalone `tab_id` literal exists (count 0). The `porttoken` literal (0x141574628, `porttokenTabActionTabsInput`) is a neighbour, not a TabsInput field list; not used.

### 3.2 ReadConsoleInput (block 0x141574660, 300 B; field-name blob 0x141573978)

Field-name blob at 0x141573978 (56 B, verbatim): `after_cursor` `pid` `limit` `wait_ms` `source` (followed by `127.0.0.1:8224` and `src\ws.rs`). BYTE-VERIFIED. The blob is shared; which literal belongs to which struct is INFERRED from the doc association below.

Verbatim field docs:
- `after_cursor`:
  > Return entries after this cursor. Use the cursor from `execute_script` to read only output produced after that dispatch.
  (line break after `execute_script` is a literal `\n` in the source doc comment, byte 0x0a at 0x141574660+~0x47.)
- `pid`:
  > Optionally return output from only this client PID.
- `limit`:
  > Maximum entries to return (default 200, maximum 1000).
- `wait_ms`:
  > Wait up to this many milliseconds for new output (maximum 30000).

Field types (integer for `limit`, `wait_ms`; string for `after_cursor`; optional for `pid`) are NOT verified. The `integer` keyword is shared across the binary (127 hits) and cannot be tied to this struct from strings alone. Numeric bounds (200 / 1000 / 30000) are in the doc text; their enforcement in code is NOT located.

### 3.3 ExecuteScriptInput (block 0x141574830, 96 B; field-name blob 0x141573978 shared)

- `source`:
  > Luau source code to execute.
- `pid`:
  > A connected PID, or `all`. Omit to execute on all connected clients.

Field-name literals `source` and `pid` are in blob 0x141573978 (§3.2). Type of `source` (string) is INFERRED.

### 3.4 ClearConsoleInput

None. The `clear_console` block contains no `Parameters<>` entry. BYTE-VERIFIED absence.

## 4. Output schemas (field names, verified where marked)

Output field-name blob at 0x141574299 (144 B, verbatim):
`ListClientsOutput` `clients` `count` `ReadConsoleOutput` `entries` `next_cursor` `latest_cursor` `truncated` `ClearConsoleOutput` `console_cursor` `ExecuteScriptOutput` `targets`. BYTE-VERIFIED.

Mapping by adjacency (INFERRED, the blob is concatenated):
- `ListClientsOutput` = { `clients`, `count` }
- `ReadConsoleOutput` = { `entries`, `next_cursor`, `latest_cursor`, `truncated` }
- `ClearConsoleOutput` = { `console_cursor` }
- `ExecuteScriptOutput` = { `targets` }
- `TabsOutput`, `ClientInfo`, `TabInfo`, `ConsoleEntry`: field names NOT resolved. Candidate tokens in the blob around 0x1415737a0 (`state`, `radius`, `color`, `tab`, `tabs`, `message`, `tokens`, `percents`) are NOT attributed.

Output schema generation: rmcp wraps the output type in `Json<T>` and the derived schema must be an object. The error strings in §1 show this is enforced at tool-attribute build time. Per-tool output JSON is not in .rdata.

Target/ConsoleEntry field types: not verified.

## 5. Error paths (verbatim strings)

Each string is byte-verified by exact VA and length. The code site that emits it is NOT resolved unless noted.

| Tool | VA | Length | Text (verbatim) | Meaning |
|---|---|---|---|---|
| all / rmcp | 0x14157500c | 14 | `tool not found` | rmcp router: unknown tool name |
| all / rmcp | 0x141573cec | 26 | `Invalid input schema for \`` | rmcp attr build |
| all / rmcp | 0x141573d4d | 38 | `Invalid output schema for Result<Json<` | rmcp attr build |
| all / rmcp | 0x141573e2c | 31 | `Invalid output schema for Json<` | rmcp attr build |
| execute_script | 0x140ea1c54 | 51 | `No client attached, attach before running a script.` (same .rdata run also holds `Nothing to run, the script is empty.` immediately before it; that string's exact VA NOT recorded) | no client / empty script |
| execute_script | 0x140ea1c95 | 13 | `not connected` (fragment of ` is not connected.`; exact VA of the leading space NOT recorded) | pid given but not connected |
| execute_script | 0x141573bd6 | 20 | `Script dispatched to ` + fmt arg + `.` | success text |
| clear_console | 0x141573b9d | 16 | `Console cleared.` | success text |
| execute_script | 0x141573bad | 19 | `the selected client` | target label |
| execute_script | 0x141573bc0 | 21 | `all connected clients` | target label |
| tabs | 0x1415741f8 | 159 | `This action needs the tab's id. Call tabs with action list to find it.` + `write needs content, the tab's full new text.` + `+The window sent back something unexpected: ` | tabs argument/validation errors and window-reply error |
| tabs / window | 0x141574ae8 | 68 | `Potassium's window did not answer. Open the workspace and try again.` | Tauri window reply timeout |
| auth (r3-08 §5) | 0x14006a6ef (code) | 47 | `A valid Potassium MCP bearer token is required.` | HTTP 401 path. Carried from r3-08 §5, NOT re-read this pass. |

Error-path gaps:
- No `unknown client` / `no such tab` / `invalid script` strings beyond those above. The tab-not-found text for `tabs` is NOT found (search for `No such`, `no such`, `not found`: `no such` hits at 0x1416d6319 / 0x1416d63c1 belong to another area, not MCP).
- `Unauthorized` hits (5) are at 0x1414b1d35, 0x1414b1d9a, 0x1414b2030, 0x1414e297e, 0x141705e3a; none is in the MCP string block 0x141573000-0x141576000. Not attributed.

## 6. Handler VA attribution: corrections and candidates

### 6.1 R3-8 attributions REFUTED

R3-8 (r3-08 §4) listed `desc xref fn` for `list_clients` = `0x1402eee80`, `read_console` = `0x1402eefc0`, `execute_script` = `0x1402ef270`. Disasm this pass:
- `0x1402eee80` (254 B, 49 insns): rdata refs `0x14157557e` (empty fragment), `0x1415755f4` (` drain`), `0x141575488` (`il to close sink`). These are rmcp service/SSE drain strings, NOT list_clients data.
- `0x1402eefc0` (297 B): refs `0x141575480` (`ponses` / `fail to close sink`), `0x141575670`, `0x1415756fa`. Same family, not read_console.
- `0x1402ef270` (297 B): refs `0x141575480`, `0x141575898` (`closed standalone SSE stream for server-initiated disconnection`), `0x14157591a` (`t reached, dropping oldest`). SSE stream code, not execute_script.
- r3-08's `tabs` candidates `0x1402f25a0` and `0x1402f3a90` reference tokio listener / rmcp `tool.rs` strings (`0x141575b68`, `0x141574f8c`, `0x141575b50`). Generic rmcp code, not tabs-specific.

Conclusion: R3-8 handler attributions for the 3 tools are WRONG and must not be used.

### 6.2 Candidate builder/handler sites (NOT call-graph verified)

Description-fragment refs (exact `lea`, disasm verified this pass):
- `0x1402f7db0` (319 B), `0x1402f7f40` (244 B), `0x1402f8210` (309 B): reference TabsInput doc fragments (`0x14157458c`, `0x141574580`, `0x1415744f0`, `0x141574438`...`0x141574488`, `0x141574510`...`0x141574595`). Most likely the TabsInput schemars field-doc builders. CANDIDATE for tabs input schema.
- `0x14027cd30` (352 B, 1 ref `0x141573da8`), `0x14027cf80` (1820 B, 1 ref `0x141573db8`): inside the `list_clients` description span (0x141573d7e-0x141573df4). CANDIDATE for list_clients description/attr builder.
- `0x140281200` (186 B, 1 ref `0x141573eb4`): inside `read_console` description span. CANDIDATE.
- `0x140288ab0` (2369 B, refs `0x141573f18`, `0x141573f28`, `0x141573f50`, `0x14028935f`→`0x141573100`), `0x14028a760` (3690 B, refs `0x141573fa4`): inside the `clear_console` description span (0x141573f93-0x141574043). CANDIDATE for clear_console.
- `0x140292640` (2265 B, ref `0x14157404c`): inside the `clear_console` span. CANDIDATE.
- `0x140295430` (27336 B, the r3-8 "Handler A", POST path): refs `0x141574088`, `0x1415740b8`, `0x1415740c8`, `0x1415740e0`, `0x1415740f4`, `0x141574104`, `0x141574114`, `0x1415734d0`, plus `0x141579dc8`/`0x141579d64`/`0x14157b478`. Touches the `execute_script` description span (0x141574098-0x14157411a). CANDIDATE that embeds the execute_script attr; attribution NOT verified (large function).
- `0x14029ffe0` and `0x1402a46e0` (r3-8 "Handler B"): ref `0x14157414c`..`0x14157417c` (execute_script span) and `0x1415741f8` (tabs error string, 4 refs). CANDIDATE for execute_script input type handling and tabs error emission.
- `0x1402d5180` (21197 B, 85 rdata refs): references `0x141574820`, `0x141574850`, `0x141574866`, `0x141574838`, `0x141574884`, `0x1415748c0` (exec_src doc, `mcp-token` alphabet), `0x141574958`, `0x141574998`. CANDIDATE for execute_script arg parsing plus token compare.
- `0x1403101b0` (25089 B, 153 rdata refs) and `0x140318d00`: reference `0x141574958` and window error text. Large; NOT attributed.

Handler VAs for the 5 tools: NOT RESOLVED. The required 128 B disasm per handler is NOT produced (no verified handler VA to disasm). Next step: walk the rmcp `ToolRouter::call` / `tools/call` dispatch (0x1403445b0 refs `tool not found` in the router region) and enumerate the name-compare ladder (names are compared by immediate, r3-8 §3 `pcmpeqb` ladder in dispatcher 0x14006d3e0).

## 7. Rate limiting

- Search for `rate`, `Rate`, `throttl`, `cooldown`, `per second`, `Retry-After`, `retry`, `too many`: no MCP-related hit. `throttl` hits (0x14035039d, 0x1414fbe66, 0x141544ee6, 0x14157868e, 0x141578a7f) are WebView2 `BackgroundThrottlingPolicy` / `background-throttling` window options (0x14157868e, 0x141578a7f), not MCP.
- `too many` (26 hits) and `retry` (18) are in unrelated code areas (0x1416xxxxx and 0x1414xxxxx), not in 0x141573000-0x141576000 or the tool-description blocks.
- Documented caps only: read `limit` default 200, max 1000; `wait_ms` max 30000 (§3.2). Enforcement code NOT located.
- Per-session / per-tool limit: NOT FOUND. Negative result, BYTE-VERIFIED only at the string level.

## 8. Open items

1. Resolve handler VA per tool: walk the rmcp `tools/call` path from the router (`0x1403445b0` region) and the `[rdx+0x1d8]` discriminant in dispatcher `0x14006d3e0` (r3-8 §3). Required before any disasm.
2. Confirm the `tabs` name literal (`0x1415737c1` candidate).
3. Confirm TabsInput field-name literals (`id`, `name`, `content`, `action`) by finding the serde field visitor (the `missing field`/`unknown field` error strings at 0x141489cc9 / 0x141489cdd are generic serde).
4. Confirm ReadConsoleInput/ExecuteScriptInput field assignment to structs (blob 0x141573978 order).
5. Output field types (`count`, `truncated`, `targets`) not verified.
6. Per-tool input/output JSON Schema bytes: impossible from .rdata (runtime-generated). To get verbatim JSON, run the schema generator (dynamic) or hook `serde_json::to_string` of the Tool list. Not a static task. Dynamic capture is OUT OF SCOPE for this round (no live runs).

## 9. Files

- This note: `C:\Users\dasti\Desktop\Potassium-RE\_gap_closure\2026-12-01-r4-10-rmcp-5-tools-schemas.md`
- Helper scripts (scratchpad only, not project): `C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\r4\`
- Prior R3-8: `C:\Users\dasti\Desktop\Potassium-RE\_gap_closure\2026-12-01-r3-08-mcp-handlers.md` (its §4 handler attribution is superseded by §6.1 here).
