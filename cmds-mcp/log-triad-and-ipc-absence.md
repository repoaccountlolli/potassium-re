---
date: 2026-11-30
kind: consolidated byte-cited RE
merged-from: [F26 log-triad-mbedTLS, F86 no-pipes-no-mailslots]
binary: Potassium.dll (SHA256 e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233)
dmca: 17 USC §1201(f) interop on owner-licensed binary
---

# Log triad = mbedTLS + IPC absence

Two unrelated-feeling findings share a conclusion: **Potassium.dll has no own user-facing log channel and no IPC primitives at rest**. The "log triad" is mbedTLS 3.6.2 debug plumbing (statically linked for HTTPS). Named pipes / mailslots are absent in every encoding.

## PART A — Log triad = mbedTLS, NOT Potassium's own log

F13 labelled `FUN_1803c58a0` / `FUN_1803c59b0` / `FUN_1803c5030` as a "log triad" and `FUN_1803b3260` as a "TLS CB" root. F26 identifies all four correctly:

| Function | True identity |
|---|---|
| `FUN_1803c58a0` | `mbedtls_debug_print_msg` |
| `FUN_1803c59b0` | `mbedtls_debug_print_ret` |
| `FUN_1803c5030` | `mbedtls_debug_print_buf` |
| `FUN_1803b3260` | `ssl_tls12_parse_new_session_ticket` from `library/ssl_tls12_client.c` — a **TLS-protocol handshake parser, NOT a Windows loader TLS callback** |

### A.1 Byte-cited string decode (XOR-0xC4)

| Address | Decoded ASCII |
|---|---|
| `0x180429c90` | `C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\` |
| `0x18042e5f0` | `%s() returned %d (-0x%04x)\n` (mbedTLS `DEBUG_RET`) |
| `0x18042e610` | `dumping '%s' (%u bytes)\n` (mbedTLS `DEBUG_BUF` header) |
| `0x18042e62c` | `    %s\n` (DEBUG_BUF row flush) |
| `0x18042e634` | `%04x:  ` (hex offset) |
| `0x18042e63c` | ` %02x` (single byte) |
| `0x18042acf0` | `=> parse new session ticket` |
| `0x18042ad10` | `bad new session ticket message` |
| `0x18042ad30` | `ticket_length: %zu` |
| `0x18042ad48` | `ticket alloc failed` |
| `0x18042ad60` | `ticket in use, discarding session id` |
| `0x18042ad88` | `<= parse new session ticket` |

All strings trace to mbedTLS 3.6.2 `library/ssl_tls12_client.c` / `library/debug.c`. The vcpkg build-tree path leak confirms static-link origin (same as F07).

### A.2 Function signatures (by pseudocode + string context)

- `mbedtls_debug_print_msg(mbedtls_ssl_context *ssl, int level, const char *file, int line, const char *format, ...)` — guards `ssl != NULL`, `ssl->conf != NULL`, `ssl->conf->f_dbg != NULL`, `level <= ssl->conf->debug_threshold` (the `DAT_1804ed9c0` global). Body: format via indirect-decoded `_vsnprintf_s`-like helper (encoded ptr `0xc4c4c4c4c4890db2`), append `'\n'`, null-terminate, invoke `conf->f_dbg(p_dbg, level, file, line, buf)` via `[*param_1 + 0x28]` with context `[*param_1 + 0x30]`.
- `mbedtls_debug_print_ret(ssl, level, file, line, text, ret)` — guards same + `ret != -0x6900` (= `MBEDTLS_ERR_SSL_WANT_READ` suppressed). Body: `snprintf(buf, 512, "%s() returned %d (-0x%04x)\n", text)`, then `f_dbg` dispatch.
- `mbedtls_debug_print_buf(ssl, level, file, line, text, buf, len)` — emits header, then 16-byte-wide hex-dump rows with ASCII sidebar. Cap: `0xfff` bytes (standard mbedTLS limit).
- `FUN_1800fc380` = `vsnprintf`-wrapper used by both _print_ret and _print_buf.

### A.3 `[this+0x28]` vtable slot identity

In mbedTLS 3.6.2 `include/mbedtls/ssl.h`, the relevant struct is `mbedtls_ssl_config`:

```c
void (*f_dbg)(void *, int, const char *, int, const char *);
void *p_dbg;
```

`f_dbg` is set via `mbedtls_ssl_conf_dbg(conf, f_dbg_cb, p_dbg_user_data)`. Arg shape matches exactly. `[ssl->conf + 0x28]` = `f_dbg`, `[ssl->conf + 0x30]` = `p_dbg`. Verified: `(**(code **)(lVar1 + 0x28))(*(undefined8 *)(lVar1 + 0x30), param_2, param_3, param_4)`.

### A.4 Log sink identity — **no-op by default**

**Potassium does not register a logger in any `.text` location readable at rest.** None of the F13 readable procs contain `mbedtls_ssl_conf_dbg(conf, our_cb, our_data)`. The `conf->f_dbg` slot is therefore either:

- (a) Never set → log triad short-circuits at the `conf->f_dbg != NULL` guard and emits nothing. **Most likely.**
- (b) Set from inside an Enigma-packed init path we can't reach. Possible but no at-rest string evidence (zero `conf_dbg` xrefs, zero `OutputDebugString` imports per F19, zero `WriteFile` to a log path in F19 call sites).

**No Potassium-own log channel visible at rest.**

### A.5 `FUN_1803b3260` is a TLS-protocol handler, not a Windows TLS CB

Opens with `mbedtls_debug_print_msg(ssl, 2, "…\\ssl_tls12_client.c", 0xd39, "=> parse new session ticket")` — the `0xd39` (3385) matches line number inside mbedTLS 3.6.2 `ssl_tls12_client.c`.

- Reads `ssl + 0x1F` as `in_hslen` and checks `!= 0x16` — TLS record/handshake type byte check (0x16 = TLS `handshake`).
- Reads `ssl + 0x1D` → `in_msg[0]` and compares `== 0x04` — TLS handshake type `NewSessionTicket` = 4.
- Parses 4-byte lifetime (TLS 1.2) or 12-byte prefix (TLS 1.3 server), big-endian byte-swap of 16-bit `ticket_length`.
- Calls `calloc` (indirect encoded `0xc4c4c4c4c4890de6`) to buffer the ticket.
- Writes `session + 0x80` (ticket ptr), `session + 0x88` (ticket len), `session + 0x90` (lifetime).
- Returns `-0x7700` / `-0x7300` / `-0x7f00` on errors — standard mbedTLS codes (`BAD_HS_NEW_SESSION_TICKET`, `BAD_HS_PROTOCOL_VERSION`, `ALLOC_FAILED`).

F13's "TLS CB" label was shorthand for "TLS 1.2 handler" not "Thread Local Storage callback". Call chain: F13 found it as a root because `__security_check_cookie` xrefs don't enter it and it's not called from readable `.text` statically — dispatched from mbedTLS's handshake state machine (which lives in packed/indirect-dispatch code).

### A.6 Phase C relevance — **none to clone**

| Question | Answer |
|---|---|
| Does Potassium emit its own user-facing log? | **No** (readable at rest). No file handle, no pipe, no ODS. |
| Is the log triad valuable to clone? | **No** — mbedTLS 3.6.2 debug plumbing. Static-link mbedTLS → you get it free. |
| Does any of this affect Phase C posture target? | **No** — these functions exist because libcurl+mbedTLS is statically linked. Not clone-targets. |
| YARA fingerprint risk? | **Indirect**: vcpkg buildtree path `v3.6.2-bd2f1f8c2f.clean` XOR-C4'd in `.rdata`. At rest invisible (scrambled). Post-decrypt in memory it's visible — in-memory scanner could fingerprint our clone the same way. Mitigation: strip or rotate the vcpkg path (recompile mbedTLS from path without `v3.6.2-bd2f1f8c2f.clean`). |
| Clone-time trap? | **Soft**: if the clone also static-links mbedTLS from vcpkg at same version, these exact strings will appear in same XOR-C4 shape. Doesn't add detectability (shared dead-weight) but is an easy correlation anchor. For brand differentiation, bump mbedTLS version or build from source outside vcpkg. |

### A.7 Scope boundary

- Did NOT walk whole mbedTLS surface — only the 3 log fns + 1 handler proc. Rest (ssl_write, ssl_read, cipher init, cert parse, ECDH) still unanalyzed.
- Did NOT locate `mbedtls_ssl_conf_dbg()` caller (if any). May live in Enigma-dispatched / FNV1a-hash-dispatched init.
- Did NOT test whether `DAT_1804ed9c0` (debug_threshold) is ever written to non-zero. If zero, log triad never fires regardless of `f_dbg`.

---

## PART B — Named pipes / mailslots = NONE

**Potassium.dll does NOT use named pipes or mailslots for IPC.** Not in plaintext, not under XOR-0xC4, not as narrow ASCII, not as UTF-16LE. The scan space covers every realistic encoding.

Scan coverage: Headers + `.text` (4,103,680 B) + `.rdata` (993,280 B) + `.data` (110,824 B) + `.pdata` (134,144 B) + `.rsrc` (512 B) + `.reloc` (25,600 B) = **5,375,288 bytes**. Each result "complete" per the provider.

### B.1 Pipe-path strings

| Encoding | Pattern | Hex | Hits |
|---|---|---|---|
| ASCII plain | `\\.\pipe\` | `5C 5C 2E 5C 70 69 70 65 5C` | 0 |
| ASCII XOR-C4 | `\\.\pipe\` XOR 0xC4 | `98 98 EA 98 B4 AD B4 A1 98` | 0 |
| UTF-16LE XOR-C4 | `L"\\.\\pipe\\"` XOR 0xC4 | `98 C4 98 C4 EA C4 98 C4 B4 C4 AD C4 B4 C4 A1 C4 98 C4` | 0 |
| Ghidra string inventory | `\\.\pipe` literal | n/a | 0 |

### B.2 Pipe / mailslot API names

| Encoding | Pattern | Hex | Hits |
|---|---|---|---|
| ASCII plain | `CreateNamedPipe` | `43 72 65 61 74 65 4E 61 6D 65 64 50 69 70 65` | 0 |
| ASCII XOR-C4 | `CreateNamedPipeW` | `87 B6 A1 A5 B0 A1 8A A5 A9 A1 A0 94 AD B4 A1 93` | 0 |
| ASCII XOR-C4 | `mailslot` | `A9 A5 AD A8 B7 A8 AB B0` | 0 |

### B.3 Sibling-fork context

- **F07** confirmed XOR-0xC4 is uniform `.rdata` obfuscation (24.6% of `.rdata` is `0xC4` bytes, 5,057 XOR-C4 ASCII strings decoded). A pipe-name string in `.rdata` would surface under F86 XOR-C4 patterns. None did.
- **F19** enumerated full 484-slot / 26-DLL IAT. No `kernel32!CreateNamedPipe*`, no `kernel32!WaitNamedPipe*`, no `kernel32!ConnectNamedPipe`, no `kernel32!GetNamedPipeHandleState*`, no `kernel32!CreateMailslot*`. **Pipe/mailslot APIs not imported at all.**
- **F14** separately scanned XOR-C4 for UNC vocabulary and found no pipe primitives either.

### B.4 Interpretation for Phase C

Potassium's loader↔runtime channel is **NOT** a named pipe. IPC path is in-process only:

- F11 established lazy resolver lives in `loader.exe` (outside `runtime.dll`'s `.text`). The loader manual-maps runtime, patches XOR-C4 IMPORT names in memory, resolves via `LdrGetProcedureAddress`, fills IAT slots, then invokes `DllMain`.
- F18 established 11 thread-spawn sites via `_beginthreadex` with heap-arg trampolines — intra-process state, not cross-process messaging.
- F19 noted no `WinHttpOpen` / `InternetOpen` either. Network IPC = direct `WS2_32` sockets (25 real ordinals on WS2_32 = the heavy network edge), not pipes.

**Clone decision: do NOT add pipe/mailslot IPC to CorvusExec.** Match posture by absence. If `corvus_external/` (Tauri UI → runtime) needs a channel beyond what the current loader hijack provides, use shared memory or direct in-process calls, not named pipes — a `\\.\pipe\corvus*` string in `runtime.dll`'s `.rdata` would be a new unique YARA fingerprint we'd carry that Potassium does not.

### B.5 Byte-cite evidence IDs

All provider Ghidra 12.1.4, target SHA256 `e3a333838daa64d2…`:

- `ev_06dc7efe72aa18ace9ad6ef3fb8348ad38d4384b7c4176c825106cb287ca1414` — defined-string inventory, `\\.\pipe` literal → empty
- `ev_a2883e18a92d30c5ae59455238810fb515dc81de6d0a54939be83c117a0919b3` — raw bytes, `\\.\pipe\` XOR-C4 narrow → empty
- `ev_70e3978548a386558ca9a545fc8182a5729e54d42985a3d60f8406f6d9c5e03c` — raw bytes, `\\.\pipe\` XOR-C4 UTF-16LE → empty
- `ev_ec88b7aaea984cf34468c4556bc203e65885e4acca358cd0d60ccea527c5c0d5` — raw bytes, `CreateNamedPipeW` XOR-C4 narrow → empty
- `ev_a6149e2c7c3de5eab723b7731bd6ab64b99c0df06a9a9bdddd5d246c51a8682d` — raw bytes, `mailslot` XOR-C4 narrow → empty
- `ev_472f7f7760bd3823f5829f04cd11689cc0f206028bf60281e591f6fe6c734c2c` — raw bytes, `\\.\pipe\` ASCII plain → empty
- `ev_8c55e1f9dcceb71bb8c01ff64c7c2ace8541c535eb84128bace0a76ccee72f71` — raw bytes, `CreateNamedPipe` ASCII plain → empty
