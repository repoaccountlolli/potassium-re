---
date: 2026-11-30
fork: F243
scope: Account lifecycle (signup / 2FA / OTP / verify / email / reset / OAuth / HWID / invite / rate-limit / tiers / payment) walk on Potassium.exe
binary: C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe (28,502,528 bytes, SHA256 f598bb944f5b83171dddd29e2633c1be0e37c9e9b1ae7d22d41d4843897259d1)
dmca: 17 USC § 1201(f) interop on owner-licensed binary
status: DONE
supersedes: F238 §10 "Account lifecycle endpoints" — most F238 offsets were Brotli-dictionary / Roblox-enum / disasm-register false positives
---

# F243 — Account lifecycle walk

**TL;DR**: Potassium.exe exposes **exactly one auth-related Tauri command: `login(username, password)`**. Zero in-binary surface for signup, 2FA, OTP, email verification, password reset, OAuth, invites, tiers, payments. All of those, if they exist at all for Potassium, live on the server (`api.potassium.pro`) and are driven from a **web browser out-of-band**, not from the Tauri app. F238's §10 "Potassium supports signup + email verification + 2FA/OTP" claim is **not supported by the binary** — most of its cited offsets were coincidental substring matches inside the bundled Brotli static dictionary, Roblox enum tables, or Tauri serde field dicts.

## 1. The Potassium Tauri command inventory for auth

Byte-cited @ **`0x0148a608`** — Tauri command-name dispatch table, ordered as emitted by the generator:

```
logout session_status ws_clients run_script mcp_status mcp_reply
integrations_status integration_connect integration_disconnect
set_config set_multi_instance ws_listening
```

Followed shortly after by **`login`** (byte-cited @ **`0x0148a7a1..0x0148a7a6`** in the serde field dict `exp jwt username user.bin`, and the Tauri cmd descriptor at **`0x15f685b`** per F238 §11).

**Exactly 1 auth command**: `login`. Plus `logout` (just clears local `user.bin`, no server round-trip evident in strings).

No other auth command exists in the dispatch table:
- no `signup`, no `register`, no `create_account`
- no `verify_email`, no `send_otp`, no `verify_otp`, no `enable_2fa`, no `verify_2fa`
- no `forgot_password`, no `reset_password`, no `change_password`
- no `oauth_login`, no `oauth_callback`

## 2. The *real* auth-related strings

| Offset | Bytes | What |
|---|---|---|
| `0x0148a608` | `logout` | Tauri cmd |
| `0x0148a60e` | `session_status` | Tauri cmd — checks local JWT validity |
| `0x0148aa70` | `https://api.potassium.pro/login` | **Only** auth endpoint in binary |
| `0x0148aa87` | `Incorrect username or password.` | Login failure message |
| `0x0148a8e4` | `...expjwtusername user.bin` | Serde deserialize field dict for login response (F238 §8) |
| `0x0149ad28` | `Your session has expired. Sign out and back in.` | JWT 72h-expiry UI text |
| `0x00eed096` | `/assets/login-winter-BFGsRurw.svg` | Web UI asset (seasonal login screen) |
| `0x010ed87f` | `/assets/login-bg-BHqJBpQS.jpg` | Web UI asset (login background) |

That is the entire auth surface.

## 3. Why F238 §10 was overstated

F238 cited these offsets as evidence of `signup`/`/verify`/`email`/`2fa`/`otp` support:

| F238 cite | Offset | What's actually there |
|---|---|---|
| `signup` | `0x16e8280` | **Brotli static dictionary** — adjacent words: `signalformal1.htmlsignupprincefloat:.png"` |
| `/verify` | `0x16e8501` | **Brotli static dictionary** — adjacent words: `TheThoughseeingjerseyNews</verifyexpertinjury` |
| `email` | `0x16e690e` | **Brotli static dictionary** — adjacent words: `pieceemailframeolderphoto` |
| `2fa` | `0x8869da` | x86 disasm byte `2fA` (register-operand suffix) |
| `otp` | `0x148a8e4` | substring of serde field `snapshot pid source contents exp jwt...` — the `otp` is the gap between `pid.source` text (`pids` + `ource` reads as `...pots...idsource`), coincidental |

The Brotli static dictionary spans approximately **`0x016de000..0x01707000`** inside Potassium.exe, bundled by the Rust `brotli-decompr` crate (crate path marker byte-cited @ `0x016de13a..0x016de301`, with the full brotli data block ending near `0x01704773`). It contains ~13,170 common English words per RFC 7932 §8 (plus HTML attribute fragments and lorem-ipsum-style tokens). Any grep for `signup`/`verify`/`forgot`/`email`/`password`/`register`/`account`/`tier` inside that range is a dictionary hit, **not** a Potassium endpoint.

### Other common false-positive regions

| Region | Source | Example false-positive |
|---|---|---|
| `0x01498000..0x01538000` | Bundled Roblox Luau type stubs | `TooManyCollaborators: EnumConnectionError`, `EnumInviteState`, `PromptPremiumPurchase`, `EnumSubscriptionExpirationReason`, `EnumHttpError.TooManyRedirects`, `AddItem(..., lifetime: number?)`, `SetRateLimitForRequestType`, `OAUTH: EnumDomainType` — these all have "auth-like" tokens but are **Roblox API surface definitions** Potassium exposes to Luau scripts, not Potassium's own auth flow |
| `0x01649e00..0x01707000` | reqwest/hyper HTTP header catalog | `referer`, `referrer-policy`, `retry-after`, `set-cookie`, `strict-transport-security` — standard HTTP header names, not surfaced rate-limit UI |
| `0x015faa00..0x015fab00` | LLM assistant UI copy | `Too many messages`, `Too much of the conversation was sent at once`, `assistant rejected`, `model didn't answer`, `today's messages used up`, `allowance resets at midnight UTC` — **LLM quota text**, not auth rate-limit |
| `0x01632500..0x01633000` | Numeric digit tables | `429`, `404`, etc. as substrings in incrementing-digit scratch tables — not HTTP status handling |

## 4. 2FA / OTP / TOTP — conclusive absence

Every variant tested across ASCII + UTF-16LE in the 28,502,528-byte binary:

| Pattern | ASCII | UTF-16LE |
|---|---|---|
| `totp` | 0 | 0 |
| `TOTP` | 0 | 0 |
| `authenticator` | 0 | 0 |
| `verify_code` | 0 | 0 |
| `verify_email` | 0 | 0 |
| `email_code` | 0 | 0 |
| `enter code` | 0 | 0 |
| `6-digit` | 0 | 0 |
| `otp` | 15 | 0 — all coincidental substrings (RootPart, OtP register alias, `snapshotpid` boundary) |
| `2fa` | 13 | 0 — all x86 disasm `2fA` register-literal fragments |

**No 2FA, no TOTP, no email OTP in client.** If Potassium's server offers these, they are web-portal-only.

## 5. Password reset — conclusive absence

| Pattern | ASCII | UTF-16LE |
|---|---|---|
| `forgot` | 1 (Brotli dict) | 0 |
| `/forgot` | 0 | 0 |
| `reset_password` | 0 | 0 |
| `password_reset` | 0 | 0 |
| `/reset` | 0 | 0 |
| `change_password` | 0 | 0 |

**No password-reset flow in client.** Web-portal-only if it exists.

## 6. OAuth / third-party sign-in — conclusive absence

| Pattern | ASCII | UTF-16LE |
|---|---|---|
| `discord.com/oauth` | 0 | 0 |
| `accounts.google.com` | 0 | 0 |
| `github.com/login` | 0 | 0 |
| `discord_id` | 0 | 0 |
| `openid` | 0 | 0 |
| `oauth` | 1 (`OAUTH: EnumDomainType` — Roblox enum) | 0 |

**No OAuth integration.** Potassium accepts username + password only.

## 7. HWID binding timing — confirms F47 + F238

F47 established Potassium collects HWID (CPU brand + volume serial + MachineGuid). F238 confirmed the JWT itself has **no `hwid` claim** — token is device-free. The missing question was: **when is HWID transmitted?**

String-level evidence in Potassium.exe for `hwid`/`machine_id`/`device_id`/`fingerprint`:

| Pattern | Hits | Context |
|---|---|---|
| `hwid` | 0 | — |
| `machine_id` | 0 | — |
| `device_id` | 0 | — |
| `fingerprint` | 0 | — |
| `MachineGuid` | per F47 — collected by DLL side |

→ The Tauri shell (Potassium.exe) does **not surface the HWID as a wire field**. HWID handling lives entirely in the injected DLL per F47, which transmits to server over the injected process's own HTTPS (schannel/libcurl per F129+F240). No `hwid` field in the `login` request path.

**Conclusion:** HWID binding, if enforced server-side, is reported out-of-band by the injected `Potassium.dll` (not the launcher), attaching to the authenticated session established via `/login`. Launcher never sees HWID on wire.

## 8. Invite / referral system — conclusive absence

| Pattern | Hits (Potassium.exe) | Context |
|---|---|---|
| `invite` | 31 | All **Roblox** `EnumInviteState` / `ExperienceInviteOptions` / `InviteState` type-definition table bytes (bundled Luau types in region `0x01498000..0x01538000`). None refer to Potassium's own user invites. |
| `referral` | 0 | — |
| `referrer` | 4 | 3 × reqwest HTTP header catalog `referrer-policy`; 1 × Brotli dict |
| `invite_code` | 0 | — |
| `referral_code` | 0 | — |

**No in-binary invite / referral system.** User base growth is web-only.

## 9. Rate-limit error surface — LLM only, not auth

The only "rate-limit"-shaped strings are LLM-assistant copy at `0x0149ad28..0x0149af20`:

- `Your session has expired. Sign out and back in.`
- `in progress`
- `That's today's messages used up. The allowance resets at midnight UTC.`
- `That's today's allowance used up.` (close-up near 0x149ad80)
- `Your message is too long to send. Clear it and start again.`
- `Too many messages`
- `Too much of the conversation was sent at once. Clear it and ask again.`
- `The assistant rejected that message.`
- `The model didn't answer.`
- `The model took too long to answer.`
- `The assistant failed (…)`
- `… (…)` [formatted error suffix]
- `CompletionDiagnostic`

**All of these are chat-assistant quota / refusal strings** (F236 scope: `chat.potassium.pro/chatsrc`). They are NOT login rate-limit messages. The `/login` handler surfaces only `Incorrect username or password.` on failure — no "too many login attempts" string exists in the binary.

→ **No client-visible login rate-limit UI.** If the server rate-limits `/login`, the user sees either `Incorrect username or password.` (misleading) or no response at all. No retry-backoff hint, no "please wait N seconds" copy.

## 10. Account tiers — conclusive absence in launcher

| Pattern | ASCII hits (meaning) |
|---|---|
| `premium` | 10 — all Roblox `PromptPremiumPurchase` / `EnumMembershipType.Premium` type stubs, NOT Potassium tiers |
| `subscription` | 95 — all Roblox `EnumSubscriptionExpirationReason` / `EnumSubscriptionPaymentStatus` / `MarketplaceService:GetSubscriptionInfo` stubs |
| `lifetime` | 5 — Roblox `Debris:AddItem(lifetime)` + `Enum.PartType.Lifetime` + 1 Brotli dict |
| `tier` | 2 — 1 × `missing set after a frontier pattern` (Luau lpeg error) + 1 × Brotli-ish Spanish dict fragment |
| `trial` | 6 — all English dictionary fragments (`industrial`, `terrestrial`) |
| `free` | — | not surveyed; surface would only matter if a `is_free` claim appeared |
| `pro_user`, `pro_tier`, `is_paid`, `plan_name` | 0 | — |

**No tier indicator surfaced in the launcher.** All user capability enforcement must happen server-side — if the JWT payload carried a `tier`/`plan`/`scope` claim it would show up on the login response path; F238 confirmed only `{id, iat, exp}` in the JWT so there is no client-side tier branch logic.

## 11. Payment processor — conclusive absence

| Pattern | ASCII | UTF-16LE |
|---|---|---|
| `stripe.com` | 0 | 0 |
| `checkout.stripe` | 0 | 0 |
| `pk_live_` | 0 | 0 |
| `sk_live_` | 0 | 0 |
| `paddle.com` | 0 | 0 |
| `lemonsqueezy` | 0 | 0 |
| `payment_intent` | 0 | 0 |
| `billing` | 0 | 0 |

**No payment integration in the launcher.** Payments happen on the web portal (`potassium.pro`), not in the Tauri app. The app is a pure *authenticated client* — it holds the JWT and never sees or renders payment UI.

## 12. Single login flow — byte-cited

Reconstructed call chain, byte-cited across F238 + F243:

1. Tauri UI renders assets `/assets/login-winter-BFGsRurw.svg` (`0x00eed096`) and `/assets/login-bg-BHqJBpQS.jpg` (`0x010ed87f`) in a WebView2 widget.
2. User enters `username` + `password` into the WebView2 form.
3. Frontend calls `invoke("login", { username, password })`.
4. Rust `#[tauri::command] fn login(username: String, password: String) -> LoginResponse` (Tauri cmd descriptor @ `0x15f685b`, F238 §11) POSTs to `https://api.potassium.pro/login` (endpoint URL @ `0x0148aa70`) over `rustls` (TLS stack @ `0x16312ad`, F238 §7).
5. On 401, surfaces `Incorrect username or password.` (byte-cited @ `0x0148aa87`).
6. On 200, deserializes response with serde field set `{ ok, value, error, id, exp, jwt, username }` (dict @ `0x0148a8e4`, F238 §8). `jwt` field contents written verbatim to `bin/user.bin`.
7. For next 72h, all authenticated requests attach the JWT.
8. On expiry → `Your session has expired. Sign out and back in.` (byte-cited @ `0x0149ad28`) → user must re-enter credentials. No `/refresh` endpoint anywhere (F238 §9).

**That is the entire client-side account lifecycle.** Everything else — new account creation, 2FA setup, email verification, password reset, payments, tier upgrades — is browser-only on `potassium.pro`.

## 13. Answers to the walk questions

| Question | Answer |
|---|---|
| (a) signup endpoint path + request schema | **Not in launcher.** No signup command, no signup endpoint. Web portal only. |
| (b) 2FA — TOTP / SMS / email? | **None in launcher.** Not implemented client-side. Server may support but client has no UI for it. |
| (c) email verification | **Not in launcher.** |
| (d) password reset | **Not in launcher.** |
| (e) OAuth providers (Discord/Google/GitHub) | **None.** Potassium accepts only username + password. |
| (f) HWID collection timing | Collected by injected **DLL**, not launcher. Not transmitted via Tauri `login` request. See F47 for collection details; here only confirming it's not in launcher. |
| (g) invite-code / referral | **None.** Invite strings are Roblox-enum false positives. |
| (h) rate-limit error messages | **None for `/login`.** Only LLM-assistant quota strings exist. |
| (i) account tiers surfaced in UI | **None.** No tier/plan/premium/lifetime strings specific to Potassium (all hits are Roblox enums). |
| (j) subscription / payment integration | **None.** Zero Stripe/Paddle/LemonSqueezy. Web-portal-only payment. |

## 14. Phase C implication

CorvusExec Phase C can match Potassium's launcher auth surface with **a single Tauri command**:

```rust
#[tauri::command]
async fn login(username: String, password: String) -> Result<LoginResponse, String> {
    let resp = reqwest::Client::new()
        .post("https://auth.corvusexec.com/login")
        .json(&json!({ "username": username, "password": password }))
        .send().await.map_err(|e| e.to_string())?;
    if !resp.status().is_success() { return Err("Incorrect username or password.".into()); }
    let body: LoginResponse = resp.json().await.map_err(|e| e.to_string())?;
    std::fs::write(user_bin_path(), &body.jwt).ok();
    Ok(body)
}
```

- No 2FA, no OAuth, no password reset client-side.
- Signup / reset / 2FA all live on the web portal (saves hundreds of KB of Tauri surface).
- Match Potassium's JWT 72h server-signed expiry, device-free.
- HWID binding, if needed, enforced via injected DLL out-of-band (F47 pattern).
- No in-launcher payment integration: payments on the web.

This is the **smallest possible auth surface** — one command, one endpoint, one error string.

## 15. What this fork did NOT cover (out of scope)

- Raw byte walk of `/login` HTTP request assembly (which exact `reqwest` call-site — Rust async state machine is deep)
- LLM quota accounting (F236 scope)
- Signup / 2FA on the server side — unreachable from binary alone
- Payment flow — unreachable from binary alone

## 16. Byte-cite index

All offsets are file offsets in `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe` (28,502,528 bytes, SHA256 `f598bb944f5b83171dddd29e2633c1be0e37c9e9b1ae7d22d41d4843897259d1`). Opened read-only via REA then raw-bytes grep; no modifications. REA session on Potassium.exe was interrupted by the parent fork's prior Potassium.dll session pinning the Ghidra program identity; final evidence came from direct binary scan via Python+regex.

— F243 end.
