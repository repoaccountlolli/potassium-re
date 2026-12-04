---
status: DONE
completed: 2026-11-30
scope: F243 account lifecycle walk on Potassium.exe
---

# F243 DONE

Final: `2026-11-29-F243-account-flow.md`.

**Headline:** Potassium.exe surfaces **exactly 1 auth command**: `login(username, password)` → `https://api.potassium.pro/login` → JWT. Zero client-side signup / 2FA / OTP / email verify / password reset / OAuth / invite / tier / payment surface.

**Important supersession:** F238 §10's claim "Potassium supports signup + email verification + 2FA/OTP" is **refuted** — most of F238's cited offsets (signup @ 0x16e8280, /verify @ 0x16e8501, email @ 0x16e690e, 2fa @ 0x8869da, otp @ 0x148a8e4) are false positives: they fall inside the bundled **Brotli static dictionary** (region `0x016de000..0x01707000`, crate `brotli-decompr`), inside Roblox Luau enum type stubs (region `0x01498000..0x01538000`), or are coincidental substrings in serde field dicts / disasm register-literals. F238 §§1–9 and §11 (JWT layout, HS256 server-only, no /refresh, login command signature) stand unchanged and were corroborated.

**Discovered non-auth strings in passing:**
- `/assets/login-winter-BFGsRurw.svg` @ `0x00eed096` (seasonal web UI)
- `/assets/login-bg-BHqJBpQS.jpg` @ `0x010ed87f` (login background)
- LLM quota UI cluster @ `0x0149ad28..0x0149af20` (chat.potassium.pro/chatsrc) — F236 scope

Binary left open in REA (session pinned to Potassium.dll, not Potassium.exe, because parallel sibling fork grabbed the Ghidra program first). No commits.
