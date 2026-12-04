STATUS: COMPLETE
Date: 2026-11-29
Scope: F175 — launcher UI subsystem + comms-with-shell
Binary: Potassium.exe (28.5 MB, sha256 f598bb94...897259d1)
Verdict: Tauri 2.11.2 + wry 0.55.1 + WebView2 Rust app. Monaco editor bundled. Tauri IPC + WebSocket + rmcp 2.2.0 MCP server (bearer-auth). Injector is a separately-dropped helper (not in install dir, not embedded as rsrc). No WPM/VAE/CRT in launcher IAT — all cross-process work lives in that helper.
Deliverable: 2026-11-29-F175-loader-ui-comms.md (331 lines)
Byte provenance: mcp-rea-inspect_pe_imports JSON, blhqjre1x.output ASCII strings (118,770), ls of install layout.
