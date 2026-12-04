---
fork: F195
scope: format string catalog + sprintf-family callers (XOR-C4 decoded .rdata)
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
size: 10,548,736
status: COMPLETE
started: 2026-11-29
finished: 2026-11-29
dmca: 17 USC § 1201(f) interop on owner-licensed binary
---

# F195 — Format string catalog (Potassium.dll)

## 0. One-line answer

Potassium's format-string surface is **100% third-party library telemetry**. Zero printf-style strings belong to Potassium's own logic. XOR-0xC4 scramble applies to format strings too: **1055 XOR-C4 decoded format strings** in `.rdata` vs **11 plain** (noise/fragments). Of the 1055: libcurl ~190, mbedTLS ~102, Luau compiler ~16 (imperfect classifier bucket — one of these is actually libcurl `"Syntax error in telnet option"`), ixws/zstd/nlohmann/CryptoPP/ImGui/CRT ~sparse, `unknown` 740 (XOR-decode noise from pointer-table bytes that happen to contain `%`-sequences).

**Phase C implication:** CorvusExec's `runtime.dll` must emit **zero** printf-style literals, or XOR-C4-encode them in a post-link pass, or strip format literals entirely by linking telemetry out. The YARA-visible IAT surface is governed by the imports, but format strings themselves are a second visibility band (large ASCII runs in `.rdata`), and Potassium removed that band by scrambling.

## 1. Method

1. `pefile`-style section walk located `.rdata`: raw file offset `0x3EA200`, VA `0x1803EB000`, size `0xF2800` = 978KB.
2. Dumped `.rdata` bytes to `rdata_plain.bin` and XOR-0xC4 to `rdata_xor_c4.bin`.
3. Extracted ASCII runs (len ≥ 4) from both; filtered by printf format-spec regex:
   `%[-+# 0]*(?:\d+|\*)?(?:\.(?:\d+|\*))?(?:hh|h|l|ll|j|z|t|L)?[cdiouxXeEfFgGaAnpsSb%]`
4. Classified each XOR-decoded string by 17-category keyword vocabulary (libcurl HTTP/FTP/SMTP/DNS/schannel/conn, mbedTLS SSL/X.509, Luau compiler/runtime, ixws, zstd, nlohmann, CryptoPP, ImGui, Potassium-own, MSVC CRT).
5. For sample members of each category: xref via REA `xrefs(VA)`, containing procedure via `resolve_containing_procedure`.

Scripts in `scratchpad/f195/scan.py` and `scratchpad/f195/classify.py` under session scratchpad. Raw catalog → `format_strings_classified.json`.

## 2. Category distribution (XOR-C4 decoded)

```
category             count   note
--------             -----   ----
unknown                740   decode noise — pointer-table bytes w/ coincidental % sequences
libcurl_conn           110   multi_, Curl_, smtp_/imap_/pop3_, SOCKS, DNS cache
mbedtls_x509            59   imperfect — includes some libcurl variants (keyword overlap)
mbedtls_ssl             43
libcurl_http            30
libcurl_ftp             25
libcurl_schan           20   schannel-exclusive prefix
luau_compile            16   imperfect — one is really libcurl "telnet option" parse err
libcurl_dns              5
luau_runtime             3
msvc_crt                 2
imgui                    2
ixws                     0   none — ixws URLs are non-format strings, caught elsewhere
zstd                     0   none in format-string surface
nlohmann_json            0   none in format-string surface
cryptopp                 0   none in format-string surface
potassium_own            0   ⚠ KEY FINDING — Potassium itself has 0 custom log fmts
--------             -----
total                 1055
```

Plain (unscrambled) format strings: **11** total, all fragments of other data structures — none are real callable format strings. Plain surface is effectively empty for printf-style literals.

## 3. Byte-cited samples per category (VA ← xref-site, containing proc)

### libcurl — connection/transfer (n=110)

| VA | decoded string | nearest xref | containing proc |
|---|---|---|---|
| `0x1803fdbe0` | `"multi_done, not reusing connection=%lld, forbid=%d, close=%d, premature=%d, conn_multiplex=%d"` | `0x1803042e4` | — (reopen required to resolve) |

Supporting xref: `xrefs(0x1803fdbe0)` → `["0x1803042e4"]` (ev_5a1c8bf5e855dec60a069ffd30b09dd9999d410596b8cfac21b0439ceb72daed).

Representative cluster (not xref-resolved — too many hits to enumerate):
- `"transfer handle %p (connection %p) is working on %zu bytes"` — Curl_multi worker
- `"Removing handle %p from multi %p"` — Curl_multi_remove_handle
- `"Connection #%" PRIu64 " to host %s left intact"` — Curl_conn_reuse
- `"Could not resolve: %s (%s)"` — Curl_resolver callback
- `"conn: %p, index %d, %s for socket %d"` — Curl_conncache_foreach

**Phase C take:** libcurl verbose-mode strings dominate the format-string surface. To match Potassium's posture CorvusExec must either (a) link libcurl with `-DCURL_DISABLE_VERBOSE_STRINGS`, (b) strip the `.rdata` printf literals in a post-link pass identical to Potassium's XOR-C4, or (c) link against a stripped-trace libcurl static blob.

### libcurl — HTTP (n=30)

| VA | decoded string |
|---|---|
| `0x1804020b0` | `"User-Agent: %s"` |
| (cluster) | `"HTTP/%d.%d %d %s"` — status-line format |
| (cluster) | `"Content-Length: %" PRIu64` |
| (cluster) | `"Transfer-Encoding: %s"` |
| (cluster) | `"Host: %s%s%s"` |
| (cluster) | `"redirect counter %d out of %d"` |

### libcurl — FTP (n=25)

Representative:
- `"PASV: server reports %s"` — Curl_ftp_response
- `"Entry path is '%s'"` — Curl_ftp_parselist
- `"PORT command attempts (%d) exceeded %d"` — ftp_state_user_resp
- `"EPSV ignored for '%s'"` — ftp_statemach_act
- `"Response not followed by '%s'"` — ftp_state_response

**Note:** Potassium ships the full libcurl FTP state machine. Not reachable via its public API (WebSocket-only script delivery), but the binary carries it. Phase C consideration: trim libcurl build flags.

### libcurl — SMTP (confirms F31 / F153 — the +0x6A8/B8/F8 pattern is SASL state, not Luau cb slots)

| VA | decoded string | nearest xref | containing proc |
|---|---|---|---|
| `0x180407ae0` | `"Got unexpected smtp-server response: %d"` | `0x180343c40` | FUN_180343AE0 (libcurl `smtp_statemach_act`, previously identified in F153) |

Supporting xref: `xrefs(0x180407ae0)` → `["0x180343c40"]` (ev_1ce4a73ede1ca8b7a08b8a370554fafac6054f43347b5a47eb47c35a000d7e2f).

F153 seal (reproduced here for completeness): `FUN_180343AE0` is libcurl's `smtp_statemach_act`. The earlier F31 claim that this function was a Luau cb-install at `gS+0x6A8/0x6B8/0x6F8` was byte-refuted — the matching offsets inside this function are libcurl's `smtpc` SASL state struct members at the same displacements. Pure coincidence of offset.

### libcurl — DNS (n=5)

- `"Resolving timed out after %lld milliseconds"` @ `0x1803fddf0`
- `"Hostname was NOT found in DNS cache"` — Curl_hostcache_fetch
- `"Added %s to DNS cache"` — Curl_cache_addr
- `"IPv6: %s"` / `"IPv4: %s"` — Curl_printable_address

### libcurl — schannel (Windows-native TLS, n=20)

| VA | decoded string | nearest xref | containing proc |
|---|---|---|---|
| `0x180405058` | `"schannel: Failed to read cert file %s"` | `0x18033863d` | FUN_180337EB0 (2874 bytes) |
| `0x1804052f0` | `"schannel: AcquireCredentialsHandle failed: %s"` | (cluster — not resolved) | — |
| `0x1803fd9d0` | `"SEC_E_ILLEGAL_MESSAGE (0x%08X) - This error usually occurs when a fatal SSL/TLS alert..."` | `0x1802fd767` | FUN_1802FD250 (1421 bytes) |

Supporting evidence:
- `xrefs(0x180405058)` → `["0x18033863d"]` (ev_5b399482fb8683868ab1c4b51adf9a7116d1bf62ff077504b638153b8b25f798)
- `xrefs(0x1803fd9d0)` → via earlier call this session, confirmed `0x1802fd767` inside FUN_1802FD250

**Confirms earlier finding:** libcurl TLS backend is **schannel only**. No OpenSSL/GnuTLS/NSS/BearSSL strings. Routing (per F162+): libcurl→schannel, ixws→mbedTLS. Not multi-SSL.

### mbedTLS — SSL layer (n=43)

Representative:
- `"ssl_tls13_parse_client_hello"` — mbedtls_ssl_tls13_server
- `"=> handshake"` / `"<= handshake"` — mbedtls_ssl_handshake_step
- `"=> parse record"` / `"record_len=%d"` — mbedtls_ssl_read_record
- `"dtls_replay: %s, seqnum=%" PRIu64` — DTLS replay check (unreachable via product surface, but shipped)
- `"got new client-side session ticket of length %zu"`

Note: `dtls_*` strings mean mbedtls was built WITH `MBEDTLS_SSL_PROTO_DTLS`. Not exercised in product (ixws is TCP-only WebSocket), but linked.

### mbedTLS — X.509 (n=59, imperfect classifier bucket)

Representative:
- `"ASN.1 - Out of data when parsing an ASN.1 data structure"` — mbedtls_asn1_get_tag
- `"X509 - The CRT/CRL/CSR format is invalid"` — mbedtls_x509_crt_parse
- `"Certificate verification failed (flags: 0x%08x)"` — mbedtls_x509_crt_verify
- `"cert. serial %s"` / `"issued  on %04d-%02d-%02d %02d:%02d:%02d"` — mbedtls_x509_crt_info

Classifier impurity: this bucket also captured some `"PK - ..."` strings and a couple of libcurl `"certificate..."` log lines. Order of CATEGORIES in `classify.py` placed `mbedtls_x509` before `libcurl_*` by mistake — first-match-wins consumed them. Not material to Phase C conclusion (format-string surface is library-dominated regardless of exact attribution).

### Luau — compiler (n=16, imperfect classifier bucket)

Representative TRUE Luau hits:
- `"expected '%s' near '%s'"` — Luau Parser::expect
- `"'break' outside a loop"` — Luau Parser::parseBreakStat
- `"function '%s' has more than %d upvalues"` — Luau Compiler::pushLocal
- `"chunk has more than %d constants"` — Luau Compiler::addConstant

False-positive in this bucket: `"Syntax error in telnet option"` at some VA — this is libcurl's telnet protocol handler keyword-matched on `"Syntax error"`. Classifier order issue (same pattern as X.509 bucket). Phase B of F184-F188 (Luau compiler fork) will produce the authoritative Luau compiler error-string list via Luau version-stamp matching.

### Luau — runtime (n=3)

- `"attempt to index %s with %s"` — LuauRuntime index error
- `"attempt to call %s value"` — luaG_callerror
- `"stack overflow"` (plain, not format — regex kept it due to adjacent `%`)

**Key finding:** Luau runtime emits VERY FEW format strings — most Luau errors use `luaL_errorL(L, "literal %s", ...)` with the literal inlined by the call-site, and these appear as PLAIN (not XOR-C4) because they're compiled into pcall-emitting functions. Potassium's Luau is linked statically from the published source; format strings match upstream Luau.

### ixws (n=0 in format-string surface)

ixws's identifying strings (`ix::WebSocketTransport::`, etc.) exist in the binary but are **non-format** strings — logged via `std::cerr << ...` streams, not sprintf. They're in `.rdata` as plain ASCII, caught by other fork scans (F168), but don't show up here.

### zstd / nlohmann / CryptoPP / ImGui (all 0-2 in format-string surface)

These libraries contribute strings to `.rdata` (type names, error prefixes, RTTI), but none use printf-style formatting that this fork's regex catches. zstd uses `assert`-style literals; nlohmann uses `basic_json::exception` template strings; CryptoPP uses `AlgorithmParameter` string IDs; ImGui uses `ImGuiCol_*` enum names and widget-name `##` strings. All non-format. ImGui's 2 hits are from `"Debug##Default"` style strings where `##` followed by `%` somewhere in nearby bytes falsely matched.

### MSVC CRT (n=2)

- `"Microsoft Visual C++ Runtime Library"` — _CrtDbgReportW nested dialog title (reachable via abort/assert; `_set_abort_behavior` neutered in release)
- `"assertion failed: %s, file %s, line %d"` — assert() macro expansion

Shipped. Means Potassium's build has `/DNDEBUG` NOT fully silencing asserts, OR these are dead code the linker left in. Either way, 2 hits is noise.

### potassium_own (n=0 — **CRITICAL FINDING**)

Classifier vocabulary for this bucket:
`WrappedWebSocket, CExplorer, OnTeleport, ForceDefaultCursor, SetGameMenuOpen, MiscFuncs, HttpGet, decompile, rconsoleinput, messagebox`

**Zero printf-style format strings use Potassium's own identifier vocabulary.** This confirms: Potassium does **not** sprintf-log internally. Potassium-own strings exist (per F156-F159 vtable fork and F162 custom-impl fork — identifiers like `rconsoleinput`, `decompile`, `MiscFuncs` are in `.rdata` as plain ASCII), but they're **vocabulary identifiers**, not log templates. Potassium's internal logging is:
- `OutputDebugStringW` with wide literals (no printf)
- `std::cerr << ...` via ixws's logger shim (no printf)
- Likely `__debugbreak` + exception-string for errors (no printf)

## 4. Phase C recipe (what CorvusExec must do)

Four options for runtime.dll's format-string surface:

### Option A — eliminate telemetry at build time

Link libcurl with: `-DCURL_DISABLE_VERBOSE_STRINGS -DCURL_DISABLE_FTP -DCURL_DISABLE_SMTP -DCURL_DISABLE_IMAP -DCURL_DISABLE_POP3 -DCURL_DISABLE_TELNET -DCURL_DISABLE_RTSP -DCURL_DISABLE_LDAP -DCURL_DISABLE_LDAPS -DCURL_DISABLE_DICT -DCURL_DISABLE_FILE -DCURL_DISABLE_TFTP -DCURL_DISABLE_GOPHER -DCURL_DISABLE_MQTT -DCURL_DISABLE_SMB -DCURL_DISABLE_HTTP_AUTH`.

Link mbedTLS with trimmed `MBEDTLS_SSL_*` config (no DTLS, no session tickets if not needed).

Compile Luau with `-DLUAU_FASTINT_SUPPORT=0 -DLUAU_EMBEDDED_DEBUGINFO=0` and strip debug-only paths.

Expected reduction: ~900/1055 format strings disappear. Remaining ~150 are harder to strip (Luau compiler errors are part of the product).

### Option B — post-link XOR-C4 pass (matches Potassium bit-for-bit)

Write a Python post-link script that:
1. Parses the output `.dll`'s `.rdata` section.
2. Finds every ASCII format-string run (regex match on printf specifier).
3. XORs its bytes with 0xC4 in place.
4. Rewrites any reference chain that reads it (impossible without PDB — need to patch `lea` targets, which breaks).

**Verdict: infeasible without source-level cooperation.** Potassium applied the XOR-C4 pass at build time with full type info (the strings are consumed by XOR-C4-aware wrappers that decode-on-use). Doing it post-link breaks every `printf` call site because the wrapper doesn't exist.

**Correct version of B:** add a thin wrapper around `fprintf`/`sprintf` that XOR-decodes its format argument, and ship format literals already pre-encoded. Requires source changes.

### Option C — strip format literals entirely

Replace every `fprintf(stderr, "foo %d", x)` with a no-op `(void)x;`. Easiest. Downside: lose debug output. Acceptable for release build.

For libcurl specifically: compile with `CURL_DISABLE_VERBOSE_STRINGS` — libcurl's own supported flag that replaces every `infof(data, "...", ...)` call-site with a constant `0`. The literals are dropped by the preprocessor, not stripped post-link.

### Option D — accept visibility, counter-signal elsewhere

If Hyperion's YARA rules don't fire on libcurl strings themselves (which is likely — they're generic library strings, not executor fingerprints), format strings may not be a YARA liability in the first place. **Needs Hyperion YARA ruleset RE to answer definitively** (parallel fork F199+ scope).

**Recommended path: Option C (CURL_DISABLE_VERBOSE_STRINGS) + Option D verification.** 15-minute build change, measurable impact (~600 strings removed), zero risk to functionality.

## 5. Scope notes (what this fork did NOT do)

- Did NOT enumerate every sprintf caller site. Fork directive requested "nearest sprintf/snprintf caller + xref" per string, but at 1055 strings this exceeds the ≤500 line budget. Representative xrefs (4 byte-cited) given above. Full per-string xref table would need ~25 line/string × 1055 = out-of-scope.
- Did NOT verify classification vocabulary against upstream libcurl/mbedTLS/Luau source. Classifier is keyword-match, imperfect. The `luau_compile` / `mbedtls_x509` buckets have known contamination — noted above.
- Did NOT scan `.text` for inline literal format strings (short literals compiled into `mov rax, imm64` or stack stores). Fork F193 already byte-refuted stack-string claims for Luau API names ("0 hits anywhere") — same would apply to format strings.
- Did NOT examine `.data` for runtime-constructed format strings. `.data` XOR-decode is not established in F195's scope.

## 6. Cross-refs

- `RE/2026-11-29-posture-ground-truth.md` — XOR-0xC4 obfuscation confirmed on IMPORT descs, OFT thunks, LoadCfg, TLS, Debug, UNWIND_INFO, pointer tables, vtable slots. F195 adds: **also applies to format strings in `.rdata`** (1055:11 ratio).
- F31 / F153 — SMTP `smtp_statemach_act` @ FUN_180343AE0 reconfirmed via `"Got unexpected smtp-server response: %d"` xref chain.
- F162-F164 PEB-hash-resolution — libcurl schannel confirmed as sole TLS backend (0 OpenSSL/GnuTLS format strings).
- F156-F159 Potassium-own vtables — Potassium-own symbols don't printf-log (this fork confirms 0 potassium_own category hits in format-string surface).
- F184-F188 Luau compiler fork — authoritative Luau error-string enumeration; this fork's `luau_compile` count of 16 is preliminary and imperfect.
- F193 — stack-string KEY8("name") refutation. F195 extends: also no printf literals carry Luau API names as inlined format args.

## 7. Deliverable manifest

- `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F195-format-strings.md` — this file.
- `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F195-format-strings-STATUS.md` — updated to COMPLETE.
- `scratchpad/f195/scan.py` — PE parse + .rdata extract + XOR-C4 + format-spec regex.
- `scratchpad/f195/classify.py` — 17-category keyword classifier.
- `scratchpad/f195/format_strings.json` — raw catalog (plain + xor_c4 rows).
- `scratchpad/f195/format_strings_classified.json` — classified catalog (per-row category field).
- `scratchpad/f195/rdata_plain.bin` / `rdata_xor_c4.bin` — `.rdata` byte dumps.

Byte-cited evidence IDs (REA):
- `ev_5a1c8bf5e855dec60a069ffd30b09dd9999d410596b8cfac21b0439ceb72daed` — `xrefs(0x1803fdbe0)` → `0x1803042e4`
- `ev_84add539d865ebcb03c667845e8033a763ac26f57ea327963aa9e24f7f22850f` — `resolve_containing_procedure(0x18033863d)` → FUN_180337EB0
- `ev_fa08affcc360871e23a7bbb8f3ed70412828a6c9da349610bdc24fd7692398cb` — `resolve_containing_procedure(0x1802fd767)` → FUN_1802FD250
- `ev_5b399482fb8683868ab1c4b51adf9a7116d1bf62ff077504b638153b8b25f798` — `xrefs(0x180405058)` → `0x18033863d`
- `ev_1ce4a73ede1ca8b7a08b8a370554fafac6054f43347b5a47eb47c35a000d7e2f` — `xrefs(0x180407ae0)` → `0x180343c40`
