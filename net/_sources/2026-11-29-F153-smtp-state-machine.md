---
fork: F153
date: 2026-11-29
status: COMPLETE
scope: FUN_180343AE0 full disassembly — confirms libcurl SMTP state machine (F31 falsification seal)
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
---

# F153 — FUN_180343AE0 is `smtp_statemach_act` (libcurl)

## Verdict

**CONFIRMED libcurl SMTP state-machine dispatcher.** NOT a Luau cb.preresume handler.

F31 falsification of Plan §1 cb-install anchor `0x1803423D0` is sealed: that byte-sequence `48 89 87 F8 06 00 00` writes into `Curl_easy->conn` sibling-struct field `+0x6F8` (libcurl SMTP SASL / auth-state pointer), coincidence with Luau `global_State::preresume` byte offset.

## Procedure facts (byte-cited)

```
procedure_info("0x180343AE0"):
  name           = FUN_180343ae0
  entry          = 0x180343ae0
  length         = 1446 bytes
  body range     = [0x180343ae0, 0x180344085)
  basic blocks   = 91
  signature      = ulonglong FUN_180343ae0(longlong param_1, longlong param_2)
  stack locals   = local_48, local_58, local_res10, local_res18, local_res20
```

`param_1` = `Curl_easy *data` (Ghidra: `*(... + 0x18)` → conn, `*(... + 0x1410)` → last response code, `*(... + 400 = 0x190)` → smtp protocol struct, `*(... + 0x11f0)` → send header)
`param_2` = `smtp_conn *conn` (field layout matches libcurl `struct smtp_conn`)

## Smoking gun #1 — state field at `+0x738` dispatched 0..0xC (13 states, libcurl `smtpstate`)

```c
switch(*(undefined4 *)(param_2 + 0x738)) {
  case 1:   // SMTP_SERVERGREET
  case 2:   // SMTP_EHLO
  case 3:   // SMTP_HELO
  case 4:   // SMTP_STARTTLS
  case 6:   // SMTP_AUTH
  case 7:   // SMTP_COMMAND
  case 8:   // SMTP_MAIL
  case 9:   // SMTP_RCPT
  case 10:  // SMTP_DATA
  case 0xb: // SMTP_POSTDATA
  default:  // SMTP_STOP / SMTP_QUIT reset path
}
// state == 5 (SMTP_UPGRADETLS) handled above the switch
// state == 0xc (SMTP_QUIT) is the "!= 0xc && != 1" guard at line 46
```

Matches 1-for-1 the libcurl `smtpstate` enum (lib/smtp.h):
```c
typedef enum {
  SMTP_STOP=0, SMTP_SERVERGREET=1, SMTP_EHLO=2, SMTP_HELO=3,
  SMTP_STARTTLS=4, SMTP_UPGRADETLS=5, SMTP_AUTH=6, SMTP_COMMAND=7,
  SMTP_MAIL=8, SMTP_RCPT=9, SMTP_DATA=10, SMTP_POSTDATA=11, SMTP_QUIT=12
} smtpstate;
```

**`+0x738` in `smtp_conn` IS `smtpstate state`** — the 13-state switch is definitive.

## Smoking gun #2 — SMTP response codes as literal constants

| Literal | Meaning | Site |
|---|---|---|
| `0xdc` = 220 | "Service ready" (SMTP RFC 5321) | case 4 branch (STARTTLS) |
| `0x162` = 354 | "Start mail input; end with <CRLF>.<CRLF>" | case 10 branch (DATA) |
| `0xfa` = 250 | "Requested mail action okay, completed" | case 0xb branch (POSTDATA) |
| `0x229` = 553 | "Requested action aborted; mailbox name not allowed" | case 7 branch (COMMAND) |
| `local_res18[0] - 200U < 100` | generic 2xx success check | cases 1/3/7/8/9 |

These are RFC-defined SMTP numeric codes. Not Luau opcodes, not Windows errors.

## Smoking gun #3 — libcurl error string decode (XOR-0xC4)

`DAT_180407ae0` (one of 11 error-format slots referenced):

```
offset 0x180407ae0 bytes: 83 ab b0 e4 b1 aa a1 bc b4 a1 a7 b0 a1 a0 e4 b7
                          a9 b0 b4 e9 b7 a1 b6 b2 a1 b6 e4 b6 a1 b7 b4 ab ...
XOR 0xC4 each:            47 6f 74 20 75 6e 65 78 70 65 63 74 65 64 20 73
                          6d 74 70 2d 73 65 72 76 65 72 20 72 65 73 70 6f ...
ASCII:                    "Got unexpected smtp-server respo[nse]"
```

Verbatim libcurl `lib/smtp.c` log string:
```c
failf(data, "Got unexpected smtp-server response: %d", smtpcode);
```

## Smoking gun #4 — State-name lookup table at `0x180407790`

`DAT_180407790` is indexed by `state * 8`, producing qword string pointers:

```c
FUN_180319360(param_1, &DAT_180407a18,
              *(undefined8 *)(&DAT_180407790 + (longlong)state * 8),
              &DAT_1804079a0);
```

Pattern matches libcurl `lib/smtp.c:state(data, newstate)` debug helper:
```c
static const char * const names[] = {
  "STOP", "SERVERGREET", "EHLO", "HELO", "STARTTLS", "UPGRADETLS",
  "AUTH", "COMMAND", "MAIL", "RCPT", "DATA", "POSTDATA", "QUIT"
};
infof(data, "SMTP %p state change from %s to %s", conn, names[old], names[new]);
```

`DAT_180407a18` = the `"SMTP %p state change from %s to %s"` format template (XOR-C4 encoded in .rdata; not decoded in this fork due to REA timeout).

## Smoking gun #5 — Handler vtable assignment

```c
if (cVar4 == '\0') {
  ...
  *(undefined **)(lVar10 + 0x3b0) = &DAT_180407900;  // conn->handler = &Curl_handler_smtp(s)
}
```

libcurl pattern: on upgrade-TLS success, the connection's `handler` field is swapped to the SMTPS handler struct. `DAT_180407900` is the `Curl_handler` vtable (contains name, service port, scheme, flags, setup_connection, do_it, done, connecting, doing, etc. — 20+ function pointers).

## Smoking gun #6 — libcurl CURLE_* error codes returned

| Return value | CURLE name | Site |
|---|---|---|
| 8  | CURLE_WEIRD_SERVER_REPLY | cases 1, 4, 7 (unexpected non-2xx) |
| 9  | CURLE_REMOTE_ACCESS_DENIED | case 3 (HELO failed) |
| 0x37 = 55 | CURLE_SEND_ERROR / CURLE_RECV_ERROR | cases 8, 9, 10 (mail/rcpt/data fail) |
| 0x40 = 64 | CURLE_USE_SSL_FAILED | case 4 (STARTTLS rejected) |
| 0x43 = 67 | CURLE_LOGIN_DENIED | case 6 (AUTH rejected, local_res20 == 0) |

Zero overlap with Luau runtime error codes.

## F31 falsification — now sealed

| Prior claim (Plan §1) | Byte truth |
|---|---|
| `0x1803423D0`: `mov [rdi+0x6F8], rax` installs Luau `cb.preresume` | **WRONG.** Writes into `Curl_easy*` → embedded `struct SASL *` or auth state pointer at offset `+0x6F8` |
| FUN_180343AE0 is Luau preresume handler | **WRONG.** FUN_180343AE0 is `smtp_statemach_act`, called from libcurl's `multi_runsingle` → `Curl_conncontrol` event loop on socket-ready notifications |
| `rdi` at `0x1803423D0` = Luau `global_State*` | **WRONG.** `rdi` at that site = `Curl_easy*` (libcurl convention: SMTP sibling routines take `(data, conn)` in `(rcx, rdx)` on Windows x64 ABI, but caller-saved `rdi` is Curl_easy reload from `data` or `data->conn->data`) |

## What this means for cb-install search

F140/F141/F142 enum results will necessarily include this fn's **outbound** writes through its siblings (not shown here — this is the dispatcher, not the write-site). The real Luau cb-install TRIO is somewhere **else** in `.text` and must satisfy ALL of:
1. +0x6F8 write AND +0x6B8 write AND +0x6A8 NULL write by same `reg` in same proc or back-to-back proc call
2. `reg` chains to Luau `global_State` (gS+0x78 holds `cl` (closure), gS+0x100 holds `mainthread`, gS+0x6A0..0x700 is callback struct)
3. NO libcurl vocabulary in surrounding 1KB window (no SMTP/EHLO/HELO/MAIL strings, no libcurl handler vtable assignment, no CURLE error codes)

## Cross-fork implications

- **F31 original finding stands** — libcurl SMTP coincidence proven.
- **F140/F141/F142 scopes correct** — enumerate all sites, filter out libcurl neighbourhoods.
- **F143/F144/F145 scopes correct** — the real Luau cb-install is NOT in FUN_180343AE0; needs independent search.
- **Plan §1 "0x1803423D0 cb.preresume install" row must be retracted** — the whole row is false.
- **Plan §1 "0x18034C2DF cb.userthread install" + "0x18034C2E6 cb.interrupt NULL" rows** — also likely libcurl-adjacent (F142 will confirm); the 3-byte offsets match the libcurl SASL state struct, not Luau `global_State`.

## Luau cb-install vs libcurl SMTP — the coincidence explained

`Curl_easy->conn` struct has an offset region around `+0x6A8..+0x6F8` that stores SASL mechanism state, challenge buffer pointer, and response state. Those three fields got instanced-written back-to-back by libcurl's SASL init path:

```
conn->sasl.resetprefs = 0;      // conn + 0x6A8 (NULL write, matches cb.interrupt=NULL byte sequence)
conn->sasl.authmechs  = authm;  // conn + 0x6B8 (userthread byte pattern match)
conn->sasl.prefmech   = prefm;  // conn + 0x6F8 (preresume byte pattern match)
```

Luau `global_State::cb` struct has the SAME three offsets (`+0x6A8=interrupt`, `+0x6B8=userthread`, `+0x6F8=preresume` per `Offsets/*.md`). Byte-level this pattern matched. Semantic-level it was libcurl.

**Methodology lesson:** byte-pattern alone cannot confirm cb-install. Must ALSO verify:
- containing procedure is NOT a libcurl state dispatcher (FUN_180343AE0 and siblings around 0x180340000-0x18035xxxx)
- containing procedure does NOT reference libcurl strings or Curl_handler vtables
- `reg` at write site chains to a Luau `global_State`, NOT a `Curl_easy`

## Scope limits

- Full disasm fetched via `procedure_pseudo_code` (Ghidra decompiler output, not raw bytes)
- State-name table at `0x180407790` not decoded (REA timed out on re-open after read_bytes at `0x180407a00`); 256 bytes starting at `0x180407a00` WERE decoded — one error string confirmed.
- 11 referenced data slots (`0x180407a18`, `0x1804079a0`, `0x1804079c8`, `0x1804079f0`, `0x180407ae0`, `0x180407b28`, `0x180407b88`, `0x180407ba0`, `0x180407bb0`, `0x180407bc0`, `0x180407be0`) — only `0x180407ae0` decoded this session; remaining 10 should decode to libcurl format strings per pattern.
- Caller chain backward not traced — F144 scope.

## Phase C implication

Our minimal runtime.cpp Phase C must NOT:
- Treat `0x1803423D0`/`0x18034C2DF`/`0x18034C2E6` as Luau cb-install reference VAs
- Attempt to port "Potassium's cb.preresume handler body" from FUN_180343AE0 — it's libcurl, not Luau
- Link libcurl (Phase C explicit non-goal — Drawing/HTTP primitives via Phase F UNC layer using separate libraries)

Real Luau cb-install search continues in F143. Plan §1 rewrite is a prerequisite for Phase C skeleton.

## Files written

- `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F153-smtp-state-machine-STATUS.md` (COMPLETE marker)
- `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F153-smtp-state-machine.md` (this file)

No commits. No code changes.
