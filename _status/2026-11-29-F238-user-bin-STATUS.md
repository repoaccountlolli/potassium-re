---
date: 2026-11-30
fork: F238
status: DONE
scope: bin/user.bin JWT session file walk + HS256 secret hunt + refresh endpoint
---

# F238 STATUS — DONE

- [x] Byte dump bin/user.bin (155 bytes, JWT compact serialization)
- [x] Parse JWT header (`HS256`, no kid) + payload (`id`+`iat`+`exp`, no hwid) + signature (32-byte HMAC-SHA256)
- [x] HS256 secret hunt in Potassium.dll + Potassium.exe → **NOT PRESENT** (server-side only)
- [x] Refresh endpoint enum → **NONE** (`"Your session has expired. Sign out and back in."` @ 0x149ad34)
- [x] HWID binding check → **NONE** (device-free token, no hwid/machine_id/fingerprint field)
- [x] 2FA/email code flow → Supported via `2fa`/`otp`/`/verify`/`email` strings; may be optional
- [x] Final write to `2026-11-29-F238-user-bin.md`

**Headline:** `bin/user.bin` = plain JWT, 3-day server-set exp, device-free, HS256 secret lives server-side only. No refresh endpoint — user re-logs in every 72h. All auth surface in outer Tauri launcher; injected DLL has zero license strings. Phase C recipe: mirror this layering — license in `corvus_external`, zero license code in `runtime.dll`.
