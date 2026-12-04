# Potassium-RE

Reverse-engineering notes on `Potassium.dll` (and outer `Potassium.exe` + `Decompiler.exe`) — owner-licensed Roblox client executor. DMCA §1201(f) interop research on lawfully acquired binaries on owner's hardware.

External to the CorvusExec project tree by design — Potassium is a reference target studied across multiple projects.

---

## 📖 Read in this order

1. **[`2026-12-01-round5-closure-synthesis.md`](2026-12-01-round5-closure-synthesis.md)** — round-5 synthesis of 12-fork sweep. **ROUND-4 → ROUND-5 OVERRULES**: Blob 2 = NIST P-256 (not 512-bit unmatched); Session-ID = UUID v4 @ `0x140B2C230`; Decompiler port is internal Potassium.dll ↔ Decompiler.exe (outer doesn't hardcode); Decompiler gate v4..v14 with FASTPCALL NOP thunk. **ROUND-3 → ROUND-5 OVERRULES**: rmcp handler VAs `0x1402eee80`/`0x1402eefc0`/`0x1402ef270` are route builders not handlers — real bodies `0x1402dc770`/`0x1402dc940`/`0x1402dcaa0`/`0x1402dd040`/`0x1402dd300`. **NEW**: Outer EXE has zero injection primitives — outer is NOT an injector (ntdll = 9 I/O funcs only; no CreateRemoteThread/WriteProcessMemory/VirtualAllocEx/NtMapViewOfSection). **NEW**: Outer phones home IDA Pro + Binary Ninja HKCU recent-file lists to `telemetry.potassium.pro`. **Read this FIRST.**
2. **[`2026-12-01-gap-list-v5.md`](2026-12-01-gap-list-v5.md)** — v5 tracker post round-5. 8 CLOSED / 3 PARTIAL / 1 refuted + 11 open-at-rest as round-6 candidates + 9 permanent at-rest limits.
3. **[`2026-12-01-round4-closure-synthesis.md`](2026-12-01-round4-closure-synthesis.md)** — round-4 synthesis. Overruled where round-5 says so. Still authoritative for: 67-bucket libcurl hash table; MCP endpoint ≠ 8224; 26 DLLs/484 thunks; TDs plain in `.data`; Build A/B 1,463 rewritten bodies not thunks.
4. **[`2026-12-01-gap-list-v4.md`](2026-12-01-gap-list-v4.md)** — v4 tracker (superseded by v5).
5. **[`2026-12-01-round3-closure-synthesis.md`](2026-12-01-round3-closure-synthesis.md)** — round-3 synthesis (12-fork). Overruled where round-4/5 say so.
6. **[`2026-12-01-round2-closure-synthesis.md`](2026-12-01-round2-closure-synthesis.md)** — round-2 synthesis of 11-fork sweep closing 7 primary gaps + 4 extras. Contains **ROUND-1 → ROUND-2 OVERRULES** (encoder algorithm = multiplicative not table; RTTI = standard MSVC not non-standard; slot 2 = `_Do_call` not slot 1; Potassium.dll does NOT self-unlink from LDR; frontend = Brotli + Vue 3.5.35; MCP = streamable-HTTP not WS; RobloxPlayerBeta.dll is 100% `.byfron`). Overruled where round-3/4/5 say so.
7. **[`2026-12-01-gap-list-v3.md`](2026-12-01-gap-list-v3.md)** — v3 tracker (superseded).
8. **[`2026-11-30-gap-closure-sweep.md`](2026-11-30-gap-closure-sweep.md)** — round-1 synthesis of 19-fork sweep. Overruled where later rounds say so.
9. **[`2026-11-30-gap-list.md`](2026-11-30-gap-list.md)** — v2 tracker (superseded).
10. **[`2026-11-29-master-index.md`](2026-11-29-master-index.md)** — 21-section byte-cited consolidation of ~190 fork notes. **CAUTION**: multiple claims refuted/refined by rounds 2, 3, 4, and 5 — check the round-5 synthesis §0 and §13 for the current overrule table.
11. Pick the thematic subdir below for the topic you care about. Subject docs predating 2026-12-01 may carry superseded claims — check round-5 synthesis §0 for the current overrule list.

Root carries three live files only: this README, the master-index, the gap-list. Everything else is tucked under a labelled subdir. Each subdir holds flat subject-named docs plus a `_sources/` folder that archives the original per-fork F-notes they were merged from.

---

## 🧪 Binaries under study

| Label | Path | Size | SHA256-16 | What |
|---|---|---|---|---|
| **DLL-A** | `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll` | 10,548,736 | `e3a333838daa64d2…` | Nov 12 runtime, most forks cite this |
| **DLL-B** | `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\bin\Potassium.dll` | 10,582,016 | `2f7e7a1ca9642aab…` | Nov 29 runtime, +33 KB over A |
| **EXE-outer** | `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe` | 28,502,528 | `f598bb944f5b8317…` | Sole injector (Tauri 2.11.2 + Rust) |
| **Decompiler.exe** | `...\bin\Decompiler.exe` | 2,788,352 | `eb9cdc23…` | luau-lifter Rust sidecar |

Opened read-only, never modified. Not copied into this folder.

---

## 🗂 Thematic subdirs

Each subdir holds flat subject docs (named after the subject, not after a fork). Open any directly. The `_sources/` subfolder inside each archives the raw F-numbered fork notes those docs were consolidated from — go there for the byte-level trail behind a claim.

### Core runtime understanding

| Dir | Subject docs |
|---|---|
| [`posture/`](posture/) | [build-chain-and-init](posture/build-chain-and-init.md) · [function-inventory-and-detection](posture/function-inventory-and-detection.md) · [pe-and-section-layout](posture/pe-and-section-layout.md) |
| [`obfuscation/`](obfuscation/) | [xor-c4-and-string-encoding](obfuscation/xor-c4-and-string-encoding.md) · [encrypted-blobs-and-packing](obfuscation/encrypted-blobs-and-packing.md) · [jumptables-and-format-strings](obfuscation/jumptables-and-format-strings.md) |
| [`luau/`](luau/) | [callback-slots-and-hooks](luau/callback-slots-and-hooks.md) · [luau-compiler-and-ast](luau/luau-compiler-and-ast.md) · [luau-c-api-and-vm-sites](luau/luau-c-api-and-vm-sites.md) · [unc-dispatch-and-vocabulary](luau/unc-dispatch-and-vocabulary.md) · [roblox-integration](luau/roblox-integration.md) |
| [`rtti/`](rtti/) | [rtti-catalog-full](rtti/rtti-catalog-full.md) · [vtables-and-eh](rtti/vtables-and-eh.md) |

### Injection + system surface

| Dir | Subject docs |
|---|---|
| [`injection-peb/`](injection-peb/) | [external-loader-and-injection](injection-peb/external-loader-and-injection.md) · [peb-walker-and-fnv-resolver](injection-peb/peb-walker-and-fnv-resolver.md) · [memory-and-handle-primitives](injection-peb/memory-and-handle-primitives.md) |
| [`outer-exe/`](outer-exe/) | [outer-injector-and-posture](outer-exe/outer-injector-and-posture.md) · [build-metadata-and-leaks](outer-exe/build-metadata-and-leaks.md) · [vendored-libs-inventory](outer-exe/vendored-libs-inventory.md) |
| [`threading/`](threading/) | [threading](threading/threading.md) |

### Sidecar subsystems

| Dir | Subject docs |
|---|---|
| [`net/`](net/) | [libcurl-schannel-stack](net/libcurl-schannel-stack.md) · [mbedtls-ixwebsocket-ws](net/mbedtls-ixwebsocket-ws.md) · [tls-pinning-endpoints](net/tls-pinning-endpoints.md) |
| [`crypto-hash/`](crypto-hash/) | [cryptopp-catalog](crypto-hash/cryptopp-catalog.md) · [aes-sha-hashes-and-helpers](crypto-hash/aes-sha-hashes-and-helpers.md) · [fnv-hashset-primitive](crypto-hash/fnv-hashset-primitive.md) |
| [`ui-render/`](ui-render/) | [in-process-overlay](ui-render/in-process-overlay.md) · [external-tauri-launcher](ui-render/external-tauri-launcher.md) |
| [`license-update/`](license-update/) | [license-and-hwid](license-update/license-and-hwid.md) · [account-flow-and-update](license-update/account-flow-and-update.md) |
| [`cmds-mcp/`](cmds-mcp/) | [mcp-server](cmds-mcp/mcp-server.md) · [log-triad-and-ipc-absence](cmds-mcp/log-triad-and-ipc-absence.md) · [clipboard-and-input](cmds-mcp/clipboard-and-input.md) |
| [`decompiler/`](decompiler/) | [decompiler](decompiler/decompiler.md) |

### Session-scope consolidation

| Dir | Scope |
|---|---|
| [`synthesis/`](synthesis/) | Cross-fork consolidation docs from the 2026-11-29 sweep (pre-subdir merge) |
| [`archive/`](archive/) | 2026-11-12/14/22/24/25 lineage superseded by the sweep (kept for context) |

### Fork hygiene (meta only — not findings)

| Dir | Count | Scope |
|---|---|---|
| [`_status/`](_status/) | 158 | Fork meta-trails (one-line "scope done / refused / timeout" per fork) |
| [`_empty/`](_empty/) | 91 | Refused mid-fire / killed / REA-timeout stubs (<500 B each) |

---

## 🔒 Byte-cite rule

Every offset / RVA / byte / API name / VA in these docs is cited to a REA Evidence ID or a hex read in the generating session. Nothing from memory. If a claim is uncertain, the file marks it UNVERIFIED and does not ship conclusions off it. See MEMORY #0 at `C:\Users\dasti\.claude\projects\C--Users-dasti-Desktop-CorvusExec\memory\`.

## 🚫 Where NOT to look

- `_status/` and `_empty/` — meta-trail noise, not findings. Only open when auditing fork hygiene.
- `archive/` — pre-2026-11-29 docs superseded by the sweep. Lineage only.
- Each subdir's `_sources/` — raw F-notes before the subject-doc merge. The subject docs above are authoritative; open `_sources/` only when you need the byte-level trail behind a claim.
