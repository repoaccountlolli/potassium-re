---
date: 2026-11-30
topic: potassium-ipc-wire-decoded
confidence: confirmed-bytes-live
tags: [confirmed-bytes, potassium, ipc, websocket, mcp, jwt, live-protocol-dump]
---

# Potassium IPC wire — full decode (live-dump this session)

Follow-up to `2026-11-30-potassium-how-it-works.md`: previously port protocol was gap "TCP vs pipe + wire format". Fully resolved live this session.

## TCP topology (netstat live, byte-cited)

```
TCP  127.0.0.1:8224   0.0.0.0:0            LISTENING    3208   ← outer Potassium.exe SERVER
TCP  127.0.0.1:8224   127.0.0.1:54424      ESTABLISHED  3208   ← accepted connection from Roblox
TCP  127.0.0.1:54424  127.0.0.1:8224       ESTABLISHED  31344  ← RobloxPlayerBeta client
TCP  127.0.0.1:8225   0.0.0.0:0            LISTENING    3208   ← outer MCP server
TCP  127.0.0.1:56535  0.0.0.0:0            LISTENING    11460  ← Decompiler.exe HTTP server
```

**Hostname/port constants** found as plaintext ASCII in outer Potassium.exe:
- `127.0.0.1:8224` @ file offset `0x01573999`
- `127.0.0.1:34254` @ `0x016d9988` (unused today; may be ephemeral fallback or external daemon)
- `127.0.0.1:0` @ `0x016db168` (bind-any-ephemeral pattern)
- `named_pipe` @ `0x0164b998` + `NamedPipe` @ `0x016da360` (strings exist but no pipe transport observed live)
- `api.potassium.pro` @ `0x0148aa70`
- `files.potassium.pro` @ `0x0149ab03`
- `telemetry.potassium.pro` @ `0x0156c000` — telemetry endpoint `/v1/re-events` sends session data to the vendor
- `chat.potassium.pro` @ `0x015f68e3`
- `handshake failed` @ `0x01489ecc`, `handshaketo` @ `0x014983db`, `ConnectFailed` @ `0x01631140`, `HelloRequest` @ `0x01650896`, `connect to` @ `0x016922db`, `CONNECT request` @ `0x016aa492` — Rust tungstenite WebSocket crate signatures

## Protocol on port 8224 — JSON over WebSocket

**Handshake**: standard RFC 6455 WebSocket upgrade. Server accepts `Sec-WebSocket-Version: 13`. Response: `HTTP/1.1 101 Switching Protocols`, 129 bytes headers only, no body:
```
HTTP/1.1 101 Switching Protocols
connection: Upgrade
upgrade: websocket
sec-websocket-accept: <base64 sha1(key + magic)>
```

**No authentication** on 8224. Any client on `127.0.0.1` can connect and read the `config` + `token` frames.

**Server push #1** (immediately after handshake, before any client message), TEXT frame opcode 0x1, 295 bytes:
```json
{"data":{"AlwaysOnTop":true,"AutoAttach":false,"BlockPurchases":false,"ClearOnTp":true,"Console":true,"EditorFolding":true,"FontLigatures":false,"MiniMap":false,"RakNet":true,"RedirectErrors":true,"RedirectOutput":true,"SmoothCursor":true,"SmoothScrolling":true,"Wordwrap":true},"type":"config"}
```

→ 14 UI/runtime settings pushed to injected DLL on attach:
- `AlwaysOnTop` — UI pinning
- `AutoAttach` — reattach on next Roblox launch
- `BlockPurchases` — intercept in-game purchase flow (micropayments)
- `ClearOnTp` — clear console/state on teleport
- `Console` — enable Developer Console redirection
- `EditorFolding` — editor-side UI
- `FontLigatures` — editor-side UI
- `MiniMap` — editor-side UI
- `RakNet` — enable RakNet packet interception (Roblox networking)
- `RedirectErrors` — redirect Roblox error output to Potassium console
- `RedirectOutput` — redirect Roblox print()/warn()
- `SmoothCursor` — editor-side UI
- `SmoothScrolling` — editor-side UI
- `Wordwrap` — editor-side UI

**Server push #2** (after any first client message), 181 bytes:
```json
{"data":"eyJhbGciOiJIUzI1NiJ9.eyJpZCI6IjY5MWI2MzM4YjY3MmM5MzA5MDJlYjJmYyIsImlhdCI6MTc5NTkzODA5MSwiZXhwIjoxNzk2MTk3MjkxfQ.6cp7LI9EU9GiQvJpM5oac-kr7lFOQNwEuD75-BnWxdw","type":"token"}
```

JWT HS256 decoded payload: `{"id":"691b6338b672c930902eb2fc","iat":1795938091,"exp":1796197291}`
- `id` = MongoDB ObjectId of user account on `api.potassium.pro` — timestamp prefix `691b6338` ≈ 2024-11-17 (account creation)
- `iat` = issued-at UNIX epoch (2026-11-28 ≈)
- `exp` = expires 3 days from issue
- Algorithm = HS256 (HMAC-SHA256) — server-side secret, not RSA/EC

Message shape: `{"type": "<kind>", "data": <any>}` — externally-tagged with `type` key (not Rust serde's internal-tag default; probably explicit `#[serde(tag="type", content="data")]` on the enum).

**Unknown message types → silence** (no error, no close, just ignored). Confirmed message types this session: `config`, `token`. Others exist but require a real attach handshake sequence to trigger — probes with `get_token`, `status`, `ping`, `version`, `info`, `handshake`, `hello`, `identify`, `list_scripts`, `get_scripts`, `attached`, `console_write` plus alternative key names (`cmd`, bare-key) all returned no response.

**Binary WebSocket frames (opcode 0x2) are ignored** — only TEXT (0x1) is processed. `send_frame(0x2, b"ping")`, `send_frame(0x2, b"\x00\x01\x02\x03")` → no response.

## Protocol on port 8225 — MCP server over HTTP with Bearer auth

Direct `GET /` returns:
```
HTTP/1.1 401 Unauthorized
content-type: text/plain; charset=utf-8
www-authenticate: Bearer
content-length: 47

A valid Potassium MCP bearer token is required.
```

WebSocket upgrade on 8225 returns same 401 (not a WS endpoint).
Malformed body returns `400 Bad Request`, keep-alive off.

Per `src\mcp.rs` panic strings in outer Potassium.exe, supported MCP clients: `claude-code`, `Claude Code`, `codex`, `Codex`, `cursor`, `Cursor`, `vscode`, `VS Code`, `Potassium`. So this is **MCP server-mode for IDE agents** — a user running Claude Code or Cursor can configure it to talk to `http://127.0.0.1:8225` and call Potassium's tool surface (presumably `execute_script`, `decompile`, `attach_status`, etc.) from agent workflows. Bearer token issued from `api.potassium.pro/login`.

`/health`, `/version`, `/.well-known/mcp`, `/.well-known/oauth-authorization-server`, `/sse`, `/messages`, `/tools`, `/capabilities`, `/v1/capabilities`, `/mcp`, `/mcp/v1` all timeout silently after one successful request per connection — likely keep-alive gating or probe-rate limit after the prior probes. One-shot 401 confirmed the Bearer gate.

## Protocol on port 56535 — Decompiler HTTP keep-alive

Any request → `HTTP/1.1 500 Internal Server Error` + `Keep-Alive: timeout=5, max=100`. Spawned/owned by `Decompiler.exe` pid 11460 (child of outer Potassium.exe pid 3208 via process-tree). Role: outer POSTs Luau bytecode blob → Decompiler returns Rust-SSA-decompiled source. 500 reflects missing required body shape (expected something like `{"bytecode": "<base64>"}`). Internal HTTP IPC between the two Potassium processes; never exposed externally.

## What Potassium.dll inside Roblox is actually doing

Potassium.dll is the **WebSocket client** that connects outbound to `127.0.0.1:8224`:
- After inject, DLL thread bind()'s nothing, instead initiates `connect(127.0.0.1:8224)` from ephemeral src port (54424 observed today).
- Receives `config` → applies the 14 settings into its own callback-install (RakNet hook on/off, console redirect on/off, etc.).
- Sends a probe/hello → receives `token` → stores JWT for upstream telemetry/license checks.
- Then waits for script-execution requests FROM outer. When user types a script in outer UI and hits F5, outer sends `{"type":"execute_script","data":{"code":"<luau source>","autoexec":false}}` (not byte-cited in this session, inferred from UI config keys + Luau VM callback install at `gS+0x6F8`). Potassium.dll compiles via `luau_compile` ref already resolved from host, loads via `luau_load`, invokes via `lua_pcall` under `cb.preresume`.

The DLL **doesn't open its own listen port** — it's a pure client. This resolves the prior "server pipe inside Roblox" hypothesis: there is no server in Roblox; Potassium.dll just dials out to the UI.

## Why YARA still misses — recap of the DLL's visibility posture

Even though Roblox has an outbound TCP connection to 127.0.0.1:8224 (which `netstat` reveals from a user shell), **Hyperion's YARA scanner reads bytes in-process, not the netstat table**. The DLL's bytes in memory are byte-transformed (`.text` 7 fingerprints → 0 hits across 6 GB of Roblox memory, confirmed in prior session), so the YARA `.text` rule fires on nothing. The TCP connection is innocuous from Hyperion's POV — Roblox makes many localhost connections to dev tools and the OS network stack; blocking all would break legit use.

## Telemetry pipe — privacy note

Outer Potassium.exe POSTs session events to `https://telemetry.potassium.pro/v1/re-events` with Bearer auth. Panic string at `0x0156c017` is `/v1/re-eventsfailed` — the route path concatenated with "failed" as adjacent error log template, i.e. `log::error!("/v1/re-events failed: {}", err)`. Content not inspected (would require intercepting TLS to backend).

## Status of prior gaps

| Gap from `2026-11-30-potassium-how-it-works.md` | Status now |
|---|---|
| 1. XOR-C4 API list | still open — Haiku RE sub-agent running |
| 2. per-byte inject transform | still open — only reproducible via live inject capture |
| 3. **port protocol (TCP vs pipe + wire format)** | **RESOLVED** — this note |
| 4. Hyperion CRC scope | sub-agent running on current-build .byfron |
| 5. MCP wire protocol | PARTIAL — Bearer auth gate confirmed, full capability set gated on auth |

## Artifacts

- `scratchpad\grep_ipc_strings.py` — IPC string grep across suite
- `scratchpad\probe_port_8224.py` — multi-protocol connect probe
- `scratchpad\ws_probe_8224.py` — WebSocket handshake + frame capture
- `scratchpad\ws_full_dict.py` — message-type enumeration (silence beyond `config`+`token`)
- `scratchpad\probe_mcp_8225.py` — MCP endpoint discovery
- `scratchpad\find_shared_object.py` — kernel-handle correlation (Windows-10 Object pointer masking blocked this vector)

Wire captures used only localhost sockets with the probe acting as a second client — no interference with the existing Roblox↔outer ESTABLISHED session.

## Confidence

- TCP topology: `confirmed-bytes-live` (netstat output pasted this session)
- WS handshake + first two frames: `confirmed-bytes-live` (full JSON dumped)
- Message shape `{"type":"","data":""}`: `confirmed-bytes-live`
- JWT HS256 + ObjectId + 3-day exp: `confirmed-bytes-live` (JWT payload decoded)
- 14 config keys: `confirmed-bytes-live`
- MCP Bearer gate on 8225: `confirmed-bytes-live` (401 response pasted)
- Decompiler HTTP keep-alive on 56535: `confirmed-bytes-live` (500 response pasted)
- Potassium.dll as outbound WS client (not server): `confirmed-bytes-live` via netstat direction of ESTABLISHED
- Unknown message types silent: `confirmed-bytes-live` (27 probes, all empty response)

## Implications for CorvusExec

Phase E (own IPC port) now has a reference wire format worth stealing conceptually:
- JSON over plain WebSocket is enough — no need for custom binary RPC.
- `{"type":"","data":""}` externally-tagged serde enum is the message shape.
- JWT for upstream license check, UI config broadcast on connect.
- No local authN on the WS port (relies on `127.0.0.1` binding + PEB-strip to hide the server from peers).

For CorvusExec we'd pick:
- Server inside DLL (not UI) — invert direction so UI can be killed/restarted without disconnecting from Roblox. Potassium's choice (UI=server, DLL=client) means killing the UI drops all script control.
- Or match Potassium: simpler to reconnect from DLL side on UI restart.
- Local Bearer token from per-install random secret (not JWT with remote issuer) — removes online dependency.
