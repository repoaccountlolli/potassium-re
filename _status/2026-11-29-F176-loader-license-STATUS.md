---
fork: F176
status: COMPLETE
date: 2026-11-29
---

# F176 STATUS — COMPLETE

Deliverable: `2026-11-29-F176-loader-license.md` (byte-cited, 28 MB binary parsed this session).

Headline: **YES — Potassium.exe talks to a license server before mapping the runtime.**

- Loader IS `Potassium.exe` (NOT `loader.exe` — directive premise corrected). Found at `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe` (28,502,528 B, SHA256 `f598bb944f5b83171dddd29e2633c1be0e37c9e9b1ae7d22d41d4843897259d1`, MSVC 14.51, build ts `0x6AFE38FB` = 2026-11-18 23:47 UTC).
- Primary endpoint: `https://api.potassium.pro/login` @ RVA `0x148C268`.
- Session persistence: HS256 JWT in `bin/user.bin` (155 B; parsed this session: id=`691b6338b672c930902eb2fc`, 3-day exp).
- Auth header: `Authorization: Bearer <JWT>` + `Content-Type: application/json`.
- Other endpoints: `files.potassium.pro/{version,resource,hashes,gui_name}` + `telemetry.potassium.pro/v1/re-events` + Roblox `setup-aws.rbxcdn.com`.
- TLS/HTTP: **pure-Rust** `rustls-0.23.41` + `ring-0.17.14` + `hyper-util-0.1.20` + `tokio-1.52.3`. **NO winhttp/wininet/schannel/libcurl/mbedtls imports.** Only `ws2_32.dll` for raw TCP.
- HWID: Luau `declare function gethwid(): string` @ RVA `0x156C10D`, implemented via `NtDeviceIoControlFile` / `DeviceIoControl` (no MachineGuid / wmic / SMBIOS literals present).
- No embedded pubkey/cert (PEM, RSA-2048 SPKI, P-256 SPKI, Ed25519 SPKI all MISS across 28 MB). Server trust = OS root CA store only.
- Framework: Tauri 2.11.2 Rust app (confirms hybrid-architecture memory entry #-1). Monaco UI via WebView2.
- Bonus: Potassium.exe also hosts an **MCP server** on localhost (claude-code/codex/cursor/vscode integration, `src/mcp.rs`).
- Manifest requires admin (`.rsrc` @ raw `0x1B21873`) — needed for injection.

Phase-C implication: license comms stay in `corvus_external/` (Tauri Rust) — never add winhttp/wininet/schannel imports to `runtime.dll`. This is the whole point of Potassium's split: fat Rust loader + lean obfuscated C++ runtime.

Binary left closed. Report-only. No commits, no code changes.
