---
date: 2026-11-29
scope: F244 auto-update flow
status: DONE
final: C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F244-auto-update.md
---

Full flow mapped. Custom updater (no tauri-plugin-updater). 4 endpoints:
- `files.potassium.pro/version` — target Roblox build + Potassium semver
- `files.potassium.pro/gui_name` — obfuscated filename per version
- `files.potassium.pro/resource` — binary payload (ZIP)
- `files.potassium.pro/hashes` — SHA256 integrity list

Triggers: `check_for_update(auto: bool)` Tauri command — `auto:true` on startup, `auto:false` on manual button. Plus `download_binaries` separate command for install phase.

Install dir: `%LOCALAPPDATA%\Potassium\`. Temp dir: `potassium_update_<rand>\`. Archive: `update.zip` with Zip Slip guard.

Integrity: **TLS-only** (rustls WebPkiServerVerifier) + SHA256 /hashes list. **No Ed25519/Minisign/pk_verify** separate signature layer. The 3 `sha256-X+kGX93...` strings are WebView2 CSP SRI pins, NOT update-signing.

Defender detection: `os error 225` → "Windows Defender flagged <file>. Add Potassium's folder to Defender's exclusions."

Managed files: Potassium.exe + Potassium.dll + Decompiler.exe.

Telemetry: off-thread `thread::spawn` to `telemetry.potassium.pro/v1/re-events`.

Full byte-cites in final report.
