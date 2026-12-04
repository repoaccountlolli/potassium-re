---
date: 2026-11-30
scope: F235 — Backend endpoint vocabulary walk for both binaries
status: PARTIAL — Potassium.dll exhaustive; Potassium.exe Defender-quarantined, prior-fork data only
binaries:
  - C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll (10,548,736 bytes, SHA256 e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233)
  - C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\Potassium.exe (MISSING — Defender quarantine per F172/F175)
---

# F235 — Backend endpoint vocabulary

## Headline

**Potassium.dll makes ZERO direct outbound HTTPS/WebSocket calls to any `potassium.pro` endpoint.** Entire backend communication (login, version, telemetry, script-storage, LLM backend) lives in **Potassium.exe** (the Tauri launcher). The injected runtime talks only to the launcher via local ixws WebSocket (ref F42 + F161 + F226).

Architectural split:
```
IDE (claude-code/cursor/vscode)
    ↓ MCP Streamable-HTTP (bearer token)
Potassium.exe (Tauri launcher)       ←→ api.potassium.pro/login       (HS256 JWT → bin/user.bin)
    │                                 ←→ files.potassium.pro/version  (TLS-pinned Google Trust WE1)
    │                                 ←→ telemetry.potassium.pro       (per F138)
    │                                 ←→ (own) LLM backend              ("allowance resets at midnight UTC" per F175)
    │
    ↓ local ixws (localhost bind)
Potassium.dll (in-process RobloxPlayerBeta)
    └─ NO outbound HTTPS. Pure runtime.
```

## Method

Potassium.dll (5,375,288 bytes mapped) walked exhaustively:
- Plain ASCII url regex `https?://…` — **0 hits**
- UTF-16LE plain url regex — **0 hits**
- XOR-0xC4 ASCII url regex — 4 hits (all libcurl docs, dharma GitHub — see §2 below)
- XOR-0xC4 UTF-16LE — 0 hits
- XOR-0xA4 ASCII url regex — 0 hits
- 10 additional XOR keys × hostname fragment grep (`potassium.pro`, `rbxcdn.com`, `api.`, `files.`, `telemetry.`) — **0 hits across all keys**
- Plain host fragment grep (`potassium`, `rbxcdn`, `roblox`) — **0 hits**
- Common REST path grep (`/login`, `/version`, `/auth`, `/token`, `/api/`, `/v1/`, `/v2/`, `/mcp`, `/execute`, `/runscript`, `/user`, `/users`, `/files`, `/upload`) — 0 Potassium hits; 1 libcurl `/login` false-positive (part of `curl-user:password` template)
- Local-host / WebSocket fragment grep (`127.0.0.1`, `localhost`, `ws://`, `wss://`, `0.0.0.0`, `[::1]`, `:8224`, `:1420`) — only libcurl built-in resolver defaults and protocol templates

Potassium.exe (28.5 MB Tauri) — **cannot measure this session; binary removed by Windows Defender** (F172 reports it is Defender-quarantined; not present on disk under install root nor under Desktop subtree). Endpoint data for the launcher reconstructed from prior-fork byte-cites.

## 1. Potassium.dll — URL inventory (complete, exhaustive)

| Address (RAM) | Encoding | Decoded string | Origin |
|---|---|---|---|
| (libcurl region) | XOR-0xC4 ASCII | `https://curl.se/docs/alt-svc.html` | libcurl internal error/doc reference |
| (libcurl region) | XOR-0xC4 ASCII | `https://curl.se/docs/hsts.html` | libcurl internal |
| (libcurl region) | XOR-0xC4 ASCII | `https://curl.se/docs/http-cookies.html` | libcurl internal |
| (libcurl region) | XOR-0xC4 ASCII | `https://github.com/dharma` | libcurl changelog or test-fixture ref (`dharma/domato` fuzzer author; appears in curl test data). Not a live endpoint. |

Every URL present in the DLL belongs to the statically-linked libcurl, not to Potassium. No Potassium-originated URL at rest.

### Localhost / Bearer / authorization — all libcurl internals

| Address | Encoding | String fragment | What it is |
|---|---|---|---|
| 0x180408d90 (file 0x408d90) | XOR-0xC4 | `127.0.0.1/` within `/\:*?"<>\|...ftp....dict....ldap` | libcurl default-host / scheme table |
| 0x18047ea30 (file 0x47ea30) | XOR-0xC4 | `127.0.0.1` (lone) | libcurl internal IPv4 probe constant |
| 0x1804dd8b8 (file 0x4dd8b8) | PLAIN | `127.0.0.1` | libcurl resolver fallback in `.data` |
| 0x1803fd390 (file 0x3fd390) | XOR-0xC4 | `localhost` + `cookie contains TAB, drop` | libcurl cookie engine error path |
| 0x1803ff230 (file 0x3ff230) | XOR-0xC4 | `localhost%s` + `memory shortage` + `no_proxy` | libcurl host-match template |
| 0x1803ff440 (file 0x3ff440) | XOR-0xC4 | `host....localhost/..proxy...Failed to resolve %s '%s'` | libcurl resolver error |
| 0x180401857 (file 0x401857) | XOR-0xC4 | `Authorization: Bearer %s` | libcurl HTTP auth header template |
| 0x18040198e (file 0x40198e) | XOR-0xC4 | `Proxy-authorization.Basic...Bearer..Proxy...` | libcurl auth table |
| 0x180401a80 (file 0x401a80) | XOR-0xC4 | `Bearer authentication problem, ignoring` | libcurl error |

Every one is a libcurl build-in. The DLL contains no bearer token at rest, no custom host, no custom path — **it does not initiate any HTTP exchange of its own**. libcurl is linked but only reachable at runtime via code paths driven by the launcher-supplied URL/payload across the ixws pipe.

### Negative confirmations (searched, absent)

- `potassium.pro` — plain: 0 / XOR-0xC4: 0 / UTF-16LE: 0 / XOR-C4-UTF-16LE: 0 / XOR-{A4,7F,55,33,B4,96,42,AA,5A}: 0
- `rbxcdn.com` — 0 across all encodings
- `roblox` (any form) — 0 across all encodings
- `api.`, `files.`, `telemetry.` prefixed with `potassium` — 0 across all encodings
- `:8224` (MCP port from F226) — 0
- `:1420` (Tauri dev-URL port from F175) — 0
- `/login`, `/version`, `/v1/`, `/mcp`, `/execute` — only libcurl false-positives (above table)

## 2. Potassium.exe — reconstructed from prior-fork byte-cites (binary missing)

Potassium.exe is Defender-quarantined (F172 + F175). Not measured this session. All data below sourced from prior byte-cites — treat as second-hand until binary is restored from quarantine.

### 2.1 Known hosts

| Host | Purpose | Auth | TLS pinning | Source |
|---|---|---|---|---|
| `api.potassium.pro/login` | HS256-JWT session issuance | POST credentials → returns JWT → `bin/user.bin` (155B, 3-day expiry) | user.bin is Bearer token for subsequent calls | not byte-cited to TLS pin | F176 |
| `files.potassium.pro` | Version check + possibly script-storage + file-upload | Bearer user.bin | **TLS-pinned Google Trust Services WE1** | F138, F175 |
| `files.potassium.pro/version` | Version/update endpoint | Bearer user.bin | TLS-pinned (above) | F175 |
| `telemetry.potassium.pro` | Telemetry | Bearer user.bin (assumed) | not byte-cited | F138 |
| `setup-aws.rbxcdn.com` | External Roblox CDN access (likely for host metadata) | none | not byte-cited | F129 / F176 |

### 2.2 Local-loopback services hosted by Potassium.exe

| Bind | Protocol | Auth | Purpose | Source |
|---|---|---|---|---|
| `http://127.0.0.1:8224/mcp` | rmcp-2.2.0 Streamable HTTP | Random-string Bearer token (not JWT; distinct from `user.bin`) in `Authorization: Bearer …` + `MCP-Protocol-Version` header | MCP server exposes Roblox execution to IDEs (claude-code/cursor/vscode) | F226 |
| `http://localhost:1420/` | Tauri dev-URL | none | Tauri dev-reload bridge | F175 (likely dev-only, may not bind in release) |

Bearer token is persisted into each IDE's own MCP config (`.claude.json`, `config.toml`, `mcp.json`) by Potassium.exe's `integration_connect` Tauri command; previous file backed up to `potassium.bak` (F226).

### 2.3 LLM backend (own-hosted)

Potassium.exe embeds its own LLM API client (F175). User-visible error strings byte-cited by F175:
- `"That's today's messages used up. The allowance resets at midnight UTC."`
- `"The model didn't answer."`

Endpoint not independently byte-cited; likely a sub-domain of `potassium.pro` behind Bearer user.bin, or an aggregator (OpenAI/Anthropic via reseller). Confirm when Potassium.exe is accessible.

### 2.4 Tauri command inventory (34 commands, from F175 + F226)

Pre-F175 count was 23; F226 found 34 total across two concat blobs at `0x0148A608` and `0x015F67EE` inside Potassium.exe. Groups:
- `run_script`, `scripts_*` — script execution + storage
- `mcp_*` — MCP server control (register integration, list, etc.)
- `ws_*` — WebSocket to injected DLL
- `integration_connect` — writes Bearer token into IDE MCP config
- `get_version`, UI helpers
- (12 more unenumerated — needs F230 drain)

## 3. TLS stack cross-ref

- Potassium.dll — libcurl HTTP client linked, routed via **schannel** (F129 — Windows SSL provider). But no URLs to call against, so dead-at-rest unless launcher injects runtime-constructed URLs through the ixws pipe.
- Potassium.dll — ixwebsocket WebSocket client, routed via **mbedTLS 3.6.2** (F129). Used for local bind-back to Potassium.exe launcher, not outbound.
- Potassium.exe — Pure Rust TLS: **rustls-0.23.41 + ring-0.17.14 + hyper-util-0.1.20 + tokio-1.52.3** (F176). Handles all cloud HTTPS. TLS pinning to Google Trust Services WE1 (F138) enforced for `files.potassium.pro`.

Two orthogonal TLS stacks, zero overlap. The DLL does not share runtime state with the Tauri Rust TLS code — all cloud goes through the Tauri launcher.

## 4. Phase C implication

- **CorvusExec runtime.dll should NOT embed any outbound HTTPS primitives**. Match Potassium's split: runtime talks to loader via local ixws (or any local IPC), loader handles license/update/telemetry.
- Benefit: runtime IAT has zero WinHTTP / HTTPSendRequest / WinInet / Wininet / Ssl* exports. YARA rules checking for "DLL doing outbound HTTPS from inside Roblox process" return nothing.
- Current CorvusExec runtime still imports WinHTTP (per HEAD c1c3881 IAT dump). **Phase C shrink target**: drop winhttp entirely from runtime.dll's IAT; move all cloud code into `corvus_external/` (Tauri shell).
- MEMORY #-1 (hybrid architecture) still correct; this is one concrete YARA-visible delta to close.

## 5. Open gaps (next forks)

- F232 (helper binary hunt) — the 14.5 MB `bin/Potassium.exe` from F172 and any `%TEMP%` injector drop
- Restore `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\Potassium.exe` from Defender quarantine (owner action required)
- Once restored: F230 full Tauri command list + full URL table + rustls session-ticket handling + LLM backend host byte-cite
- F236 LLM backend endpoint deep-walk (requires Potassium.exe)

## 6. Source map

| Fact | Cited in |
|---|---|
| `api.potassium.pro/login` HS256 JWT | F176, confirmed via `bin/user.bin` read this session (header `eyJhbGciOiJIUzI1NiJ9` → `{"alg":"HS256"}`, payload `{"id":"691b6338b672c930902eb2fc","iat":1785429952,"exp":1785689152}`, HMAC-SHA256 signature 43 chars base64url) |
| `files.potassium.pro` TLS-pinned to Google Trust WE1 | F138 |
| `telemetry.potassium.pro` | F138 |
| `setup-aws.rbxcdn.com` | F176 |
| MCP `http://127.0.0.1:8224/mcp` + bearer | F226 |
| Tauri dev URL `http://localhost:1420/` | F175 |
| LLM backend "allowance resets midnight UTC" | F175 |
| Rust TLS stack | F176 |
| libcurl→schannel, ixws→mbedTLS | F129 |
| 34 Tauri commands | F175 (23) + F226 (34 total) |
| Potassium.exe Defender quarantine | F172, F175 |
| 4 libcurl-internal URLs in DLL | this fork (byte-measured) |
| Zero potassium.pro URLs in DLL | this fork (10+ encoding variants exhausted) |
