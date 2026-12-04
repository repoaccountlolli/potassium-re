---
date: 2026-11-30
kind: consolidated byte-cited RE
merged-from: [F176, F238, F243, F244]
binaries:
  - Potassium.exe SHA256 f598bb944f5b83171dddd29e2633c1be0e37c9e9b1ae7d22d41d4843897259d1 (28,502,528 B, 2026-11-18 build)
  - bin/user.bin — 155 B JWT session file (owner's local install)
  - bin/Potassium.dll (referenced for layering: 10,548,736 B, SHA256 e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233)
dmca: 17 USC § 1201(f) interop on owner-licensed binary
scope: outer Tauri launcher — license server comms, JWT session file, account lifecycle, auto-update flow
verdict_one_liner: Launcher = Tauri 2.11.2 + rustls + ring; single `login` command, HS256 JWT, 72h expiry, zero refresh, device-free token. Updater = 4-endpoint pull with TLS-only integrity + SHA256 hash list. Zero in-launcher 2FA/OAuth/reset/payment.
---

# Account flow & auto-update — outer Potassium.exe launcher

Covers the four *launcher-side* forks (F176 license-server comms, F238 user.bin walk, F243 account lifecycle, F244 auto-update). DLL-side license/HWID/expiration/sig-verify is in `license-and-hwid.md`.

## Section map

| § | Topic | Source |
|---|---|---|
| 1 | TL;DR + architectural posture | F176 §14, F243 TL;DR, F238 §9, F244 §7 |
| 2 | PE layout of Potassium.exe | F176 §1 |
| 3 | Imports — 28 DLLs, plaintext IAT, critical absences | F176 §2 |
| 4 | License-server endpoint table | F176 §3, F238 §7 |
| 5 | Auth protocol — HS256 JWT | F176 §4 |
| 6 | user.bin — the stored session file | F238 §1-§5 |
| 7 | HS256 secret hunt — NOT in client | F238 §6 |
| 8 | Login response serde field dict | F238 §8 |
| 9 | Refresh flow — NONE | F238 §9 |
| 10 | Tauri command inventory (auth subset) | F243 §1, F238 §11 |
| 11 | Why F238 §10 was overstated (Brotli dict) | F243 §3 |
| 12 | 2FA / OTP / TOTP conclusive absence | F243 §4 |
| 13 | Password reset — absent | F243 §5 |
| 14 | OAuth / third-party sign-in — absent | F243 §6 |
| 15 | HWID binding timing on wire | F243 §7 |
| 16 | Invite/referral — absent | F243 §8 |
| 17 | Rate-limit — LLM only, not auth | F243 §9 |
| 18 | Account tiers — absent in launcher | F243 §10 |
| 19 | Payment processor — absent | F243 §11 |
| 20 | Single login flow, byte-cited | F243 §12 |
| 21 | TLS / HTTP stack (pure Rust) | F176 §5 |
| 22 | Tauri command surface for update | F244 §1 |
| 23 | Update flow — step by step | F244 §2 |
| 24 | Trigger — automatic vs manual | F244 §3 |
| 25 | Version schema reconstruction | F244 §4 |
| 26 | Decompiler.exe = Moonscript engine | F244 §5 |
| 27 | SHA256 CSP SRI pins — not update-signing | F244 §6 |
| 28 | Boot order, reconstructed | F176 §7 |
| 29 | MCP server surface (cross-link) | F176 §8 |
| 30 | Install layout | F176 §9, F244 preamble |
| 31 | Negative scans (what the launcher does NOT ship) | F176 §11 |
| 32 | Phase C implications | F176 §10, F238 §13, F243 §14, F244 §7 |
| 33 | File-offset quick-reference index | F176 §12 |
| 34 | Open items | F238 §14, F244 §9 |

## 1. TL;DR + architectural posture

**YES — Potassium.exe talks to a license server (`api.potassium.pro`) before mapping the runtime.** Flow is standard SaaS-style: username/password → HS256 JWT returned → stored in `user.bin` → `Authorization: Bearer <JWT>` on all subsequent calls → **3-day refresh window with no `/refresh` endpoint**. TLS via pure-Rust rustls+ring, trusting OS root CA store (no pin). HWID computed via DeviceIoControl is exposed to Luau as `gethwid()` but **not transmitted via launcher's `login` request** — launcher never sees HWID on wire.

**Launcher auth surface = EXACTLY ONE command**: `login(username, password)`. Zero in-binary surface for signup, 2FA, OTP, email verification, password reset, OAuth, invites, tiers, payments. All of those, if they exist, live on the server (`potassium.pro` web portal) and are driven **out-of-band in a browser**, not from the Tauri app.

**Update flow** = 4-endpoint pull (`/version`, `/gui_name`, `/resource`, `/hashes`) with TLS-only integrity + SHA256 hash list. No Minisign/Ed25519 bespoke layer. `check_for_update(auto: bool)` — auto on startup, manual via UI button.

**Hybrid architecture confirmed byte-for-byte**:
- Potassium = **Tauri Rust external loader** (license + UI + MCP + WebView2 + updater) + **manual-mapped C++ internal runtime** (UNC + cb-install + Luau).
- CorvusExec's `corvus_external/` + `loader/` + `runtime/runtime.dll` is architecturally parallel.

## 2. PE layout of Potassium.exe

Parsed via raw BinaryReader:

```
mz           = 4D-5A
e_lfanew     = 0x128
PE sig       = 50-45-00-00
machine      = 0x8664 (AMD64)
num_sections = 6
timestamp    = 0x6AFE38FB → 2026-11-18 23:47:07 UTC
optMagic     = 0x020B (PE32+)
linker       = 14.51 (MSVC VS2022 ≥17.14)
sizeCode     = 0xE9F400
sizeInit     = 0xC91C00
entryRVA     = 0xE673A0   (deep in .text, near end)
image_base   = standard (PE32+ at 0x140000000 for .exe implied)
```

Sections:
```
.text    vSz=0xE9F2C7  vAddr=0x1000     rSz=0xE9F400  rPtr=0x400     chars=0x60000020 (RX)
.rdata   vSz=0xB8C2C0  vAddr=0xEA1000   rSz=0xB8C400  rPtr=0xE9F800  chars=0x40000040 (R)
.data    vSz=0xB470    vAddr=0x1A2E000  rSz=0x8C00    rPtr=0x1A2BC00 chars=0xC0000040 (RW)
.pdata   vSz=0xD1574   vAddr=0x1A3A000  rSz=0xD1600   rPtr=0x1A34800 chars=0x40000040 (R)
.rsrc    vSz=0x1BAE0   vAddr=0x1B0C000  rSz=0x1BC00   rPtr=0x1B05E00 chars=0x40000040 (R)
.reloc   vSz=0xCFE4    vAddr=0x1B28000  rSz=0xD000    rPtr=0x1B21A00 chars=0x42000040 (R-DISCARDABLE)
```

Data directories (present):
```
Import       rva=0x1A29544  size=0x244
Resource     rva=0x1B0C000  size=0x1BAE0
Exception    rva=0x1A3A000  size=0xD1574
Reloc        rva=0x1B28000  size=0xCFE4
Debug        rva=0x1743780  size=0x54
TLS          rva=0x1743980  size=0x28
LoadConfig   rva=0x1743640  size=0x140
IAT          rva=0xEA1000   size=0x1108
```

**Posture delta vs Potassium.dll**: regular MSVC build, plaintext everything, TLS + LoadConfig + Debug dirs present with normal sizes, 0x1108 IAT (vs dll's 0x660), no Export dir (same as dll), MSVC default /GS /CFG on. **NOT obfuscated** — XOR-C4 scheme is specific to the injected runtime.

## 3. Imports — 28 DLLs, plaintext IAT

Parsed from IMAGE_IMPORT_DESCRIPTOR array at file offset `0x1A27D44` (RVA 0x1A29544). All 28 Name RVAs read + resolved to plaintext ASCII:

```
bcryptprimitives.dll          (ring-0.17.14 backend; AES/ChaCha/HMAC fallback)
advapi32.dll                  (lowercase: used by Rust std)
ntdll.dll                     (RtlAllocateHeap, NtDeviceIoControlFile)
kernel32.dll                  (standard Win32)
user32.dll                    (Tauri window)
api-ms-win-core-synch-l1-2-0.dll
comctl32.dll
ole32.dll                     (COM init — WebView2)
gdi32.dll
dwmapi.dll                    (window compositing)
shlwapi.dll
shell32.dll                   (ShellExecute, SHGetKnownFolderPath)
oleaut32.dll
ws2_32.dll                    (raw sockets — rustls/hyper use TCP via WSASocket)
bcrypt.dll                    (RSA/ECDSA primitives — ring)
ADVAPI32.dll                  (uppercase: second import entry, CRT crypto)
api-ms-win-crt-math-l1-1-0.dll
api-ms-win-crt-string-l1-1-0.dll
api-ms-win-crt-heap-l1-1-0.dll
api-ms-win-crt-stdio-l1-1-0.dll
api-ms-win-crt-runtime-l1-1-0.dll
api-ms-win-crt-locale-l1-1-0.dll
api-ms-win-crt-convert-l1-1-0.dll
api-ms-win-crt-environment-l1-1-0.dll
api-ms-win-crt-time-l1-1-0.dll
api-ms-win-crt-filesystem-l1-1-0.dll
api-ms-win-crt-utility-l1-1-0.dll
MSVCP140.dll
```

**CRITICAL ABSENCES** (verified by full IAT walk — not in import list):
- `winhttp.dll` — NOT imported
- `wininet.dll` — NOT imported
- `secur32.dll` — NOT imported
- `schannel.dll` — NOT imported
- `libcurl*.dll` — NOT imported
- `openssl*.dll` — NOT imported
- `wmi*.dll` — NOT imported
- No stand-alone `mbedtls*.dll`

→ License server HTTP + TLS go through **pure-Rust rustls + ring**, statically linked. Only ws2_32 for raw TCP sockets.

## 4. License-server endpoint table

All extracted from `.rdata` via linear ASCII sweep. Each row verified by re-locating the exact literal in the binary this session.

| Endpoint | File offset | RVA | Purpose |
|---|---|---|---|
| `https://api.potassium.pro/login` | 0x0148AA68 | 0x0148C268 | Primary auth endpoint, POST username/password |
| `https://chat.potassium.pro/chatsrc` | *(adjacent — F236 scope)* | — | LLM assistant (separate subdomain) |
| `https://files.potassium.pro/version` | 0x0149AAFB | 0x0149C2FB | Potassium version check (self-update gate) |
| `https://files.potassium.pro/resource` | 0x0156B554 | 0x0156CD54 | Asset / payload download |
| `https://files.potassium.pro/hashes` | 0x0156B578 | 0x0156CD78 | Asset integrity hashes |
| `https://files.potassium.pro/gui_name` | 0x0156BAEA | 0x0156D2EA | UI name config (rebrand support) |
| `https://telemetry.potassium.pro/v1/re-events` | 0x0156BFF8 | 0x0156D7F8 | Telemetry — "re-events" = reverse-engineering events / runtime-exec events |
| `https://setup-aws.rbxcdn.com` | 0x0149A9F0 | 0x0149C1F0 | Roblox CDN for current ClientVersionUpload |

Support strings directly adjacent to `/login`:
```
0x0148AA87 "Incorrect username or password."
0x0148AB28 "Login succeeded but no session token was returned."
0x0148AB5A "preferred_username"   (OAuth-style JWT claim)
0x0148AB6D "name"                  (claim)
0x0148AB73 "sub"                   (claim — subject = user id)
```

## 5. Auth protocol — JWT HS256

### 5.1 Request format

HTTP header strings present:
```
0x015A75AF "Authorization"
0x015A7799 "Authorization: "     (with trailing space — real request header builder)
0x0156BE63 "authorizationcontent-typeapplication/json"  (concatenated header set)
0x0148A5B0 "BearerA valid Potassium MCP bearer token is required.src\mcp.rs"
0x01649909 "Proxy-Authorization: " (hyper-util-0.1.20\src\client\legacy\connect\proxy\tunnel.rs)
```

→ Requests are `Authorization: Bearer <JWT>` + `Content-Type: application/json`.

### 5.2 Response + persistence — `user.bin`

String `"user.bin"` @ file 0x148A905 / RVA 0x148C105 inside a composite literal:
```
0x0148A888 "statefromSectionfromtoSectiontosectionpathclientenabledappcontentmanageridokvalueerrorsnapshotpidsourcecontentsexpjwtusernameuser.bin"
```

`expjwtusernameuser.bin` → the stored session contains `exp`, `jwt`, `username` fields, written to `user.bin`.

## 6. user.bin — the stored session file

### 6.1 Raw file dump (155 bytes, from owner's install)

File: `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\user.bin`, last modified 2026-07-30 18:45 local (file ctime matches JWT `iat`).

```
00000000: 6579 4a68 6247 6369 4f69 4a49 557a 4931  eyJhbGciOiJIUzI1
00000010: 4e69 4a39 2e65 794a 705a 4349 3649 6a59  NiJ9.eyJpZCI6IjY
00000020: 354d 5749 324d 7a4d 3459 6a59 334d 6d4d  5MWI2MzM4YjY3MmM
00000030: 354d 7a41 354d 444a 6c59 6a4a 6d59 7949  5MzA5MDJlYjJmYyI
00000040: 7349 6d6c 6864 4349 364d 5463 344e 5451  sImlhdCI6MTc4NTQ
00000050: 794f 546b 314d 6977 695a 5868 7749 6a6f  yOTk1MiwiZXhwIjo
00000060: 784e 7a67 314e 6a67 354d 5455 7966 512e  xNzg1Njg5MTUyfQ.
00000070: 6352 7856 5976 6a4d 7671 3442 364a 3636  cRxVYvjMvq4B6J66
00000080: 646c 7154 4561 4858 7743 7a30 7053 3137  dlqTEaHXwCz0pS17
00000090: 6131 4435 4464 6e6c 2d62 30              a1D5Ddnl-b0
```

### 6.2 Layout — plain JWT, no wrapper

Standard three-part JWT (`header.payload.signature`), base64url-encoded, no length prefix, no envelope, **no at-rest encryption**. Byte-exact match to RFC 7519 compact serialization.

### 6.3 JWT header

Decodes to **`{"alg":"HS256"}`** — no `kid`, no `typ`. HS256 = HMAC-SHA256 symmetric signing.

### 6.4 JWT payload

Decodes to **`{"id":"691b6338b672c930902eb2fc","iat":1785429952,"exp":1785689152}`**:

| Field | Value | Meaning |
|---|---|---|
| `id` | `691b6338b672c930902eb2fc` | 24-char hex = MongoDB ObjectId; owner's user document `_id`. First 4 bytes = `0x691b6338` = account creation timestamp `1764033848` ≈ 2025-11-24 |
| `iat` | `1785429952` | 2026-07-30 16:45:52 UTC |
| `exp` | `1785689152` | 2026-08-02 16:45:52 UTC |

**Expiry span: exactly 72.0 hours (3 days)** — confirms F176 claim byte-exactly.

**Absent fields** (checked explicitly): `sub`, `iss`, `aud`, `nbf`, `jti`, `scope`, `tier`, `plan`, `quota`, `hwid`, `machine_id`, `device_id`, `fingerprint`, `role`, `admin`.

→ **Session is device-free.** No HWID binding inside JWT. Any device that acquires this file within the 72h window can replay it against `api.potassium.pro`. HWID binding, if present at all, lives server-side on the user document, not in the token.

### 6.5 Signature

Last segment `cRxVYvjMvq4B6J66dlqTEaHXwCz0pS17a1D5Ddnl-b0` → 32 raw bytes:

```
71 1c 55 62 f8 cc be ae 01 e8 9e ba 76 5a 93 11
a1 d7 c0 2c f4 a5 2d 7b 6b 50 f9 0d d9 e5 f9 bd
```

Matches HMAC-SHA256 output length (32 bytes). Verification requires shared secret, which lives **server-side only** (§7).

## 7. HS256 secret hunt — NOT in client

Scanned both binaries for the secret:

| Binary | `HS256` str | `jsonwebtoken` crate | Raw sig bytes | b64url sig | ASN.1 SPKI (ed25519 / RSA) |
|---|---|---|---|---|---|
| `Potassium.exe` (28.5 MB) | **0 hits** | 0 hits | 0 hits | 0 hits | 0 hits |
| `Potassium.dll` (10.5 MB) | **0 hits** | 0 hits | 0 hits | 0 hits | 0 hits |

`PublicKey` / `public_key` / `ed25519` strings do appear in `Potassium.exe` at `0x1633da6` / `0x1633db6` / `0x166075b` — but those are **rustls crate metadata type names**, not an embedded Potassium public key. ASN.1 SubjectPublicKeyInfo scan for ed25519 (header `302a300506032b6570032100`) and RSA-2048 (header `30820122…`) returned zero matches.

Client **never verifies the JWT signature**. Flow:
1. User types `username` + `password` into Tauri UI
2. `login` Tauri command POSTs to `https://api.potassium.pro/login`
3. Server validates credentials → signs JWT with server-side HS256 secret → returns to client
4. Client writes token verbatim to `bin/user.bin` and attaches it to subsequent requests
5. Server re-verifies on every API call with its own secret

→ **No local verification = no local bypass vector via secret extraction.** License enforcement is 100% network-bound.

## 8. Login response serde field dict

Rust serde deserializer field table @ `0x148a870..0x148a960`:
```
statefromSectionfromtoSectiontosectionpathclient
enabledappcontentmanager
id ok value error
snapshot pid source contents
exp jwt username
user.bin
```

Login response shape (fields consumed by `login` Tauri command handler): `{ ok, value, error, id, exp, jwt, username }`. `jwt` persisted verbatim to `user.bin`. Other fields (`state`, `fromSection`, `appcontentmanager`, `snapshot`, `pid`, `source`, `contents`) belong to other serde-deserialized response shapes sharing this compiled dict.

**No `hwid` / `machine_id` / `device_id` / `fingerprint` field** anywhere in the dict → device binding confirmed absent on wire.

## 9. Refresh flow — NONE

| Pattern searched | Hits |
|---|---|
| `/refresh` | 0 |
| `/token` | 0 |
| `refresh_token` | 0 |
| `reauth` / `relogin` | 0 |
| `/session` | 0 |

**No refresh endpoint exists.** User-visible failure path, confirmed verbatim at `0x149ad34`:

> *"Your session has expired. Sign out and back in."*

→ On expiry (72h), user must retype username + password and call `login` again. The old `user.bin` is overwritten by the new JWT.

## 10. Tauri command inventory (auth subset)

Byte-cited @ **`0x0148a608`** — Tauri command-name dispatch table, ordered as emitted by generator:

```
logout session_status ws_clients run_script mcp_status mcp_reply
integrations_status integration_connect integration_disconnect
set_config set_multi_instance ws_listening
```

Followed shortly after by **`login`** (byte-cited @ **`0x0148a7a1..0x0148a7a6`** in the serde field dict `exp jwt username user.bin`, and the Tauri cmd descriptor at **`0x15f685b`**):

```
set_always_on_top windowonrepair_client pid installDir kill_clients pids
→ login username password ←
compile_moonscript engine source download_binaries chat_sendmessage luau_diagnostics ...
```

→ Confirmed `login(username: String, password: String) -> LoginResponse` Tauri command. Credentials pass as plaintext over HTTPS (rustls-protected), no client-side pre-hashing visible at rest.

**Exactly 1 auth command**: `login`. Plus `logout` (just clears local `user.bin`, no server round-trip evident in strings).

**Not in dispatch table**:
- no `signup`, no `register`, no `create_account`
- no `verify_email`, no `send_otp`, no `verify_otp`, no `enable_2fa`, no `verify_2fa`
- no `forgot_password`, no `reset_password`, no `change_password`
- no `oauth_login`, no `oauth_callback`

## 11. Why F238 §10 was overstated (Brotli dict + Roblox stubs)

F238 §10 originally claimed Potassium supports signup + email verification + 2FA/OTP based on these string hits. F243 superseded:

| F238 cite | Offset | What's actually there |
|---|---|---|
| `signup` | `0x16e8280` | **Brotli static dictionary** — adjacent words: `signalformal1.htmlsignupprincefloat:.png"` |
| `/verify` | `0x16e8501` | **Brotli static dictionary** — adjacent words: `TheThoughseeingjerseyNews</verifyexpertinjury` |
| `email` | `0x16e690e` | **Brotli static dictionary** — adjacent words: `pieceemailframeolderphoto` |
| `2fa` | `0x8869da` | x86 disasm byte `2fA` (register-operand suffix) |
| `otp` | `0x148a8e4` | substring of serde field `snapshot pid source contents exp jwt...` — the `otp` is the gap between `pid.source` text (`pids` + `ource` reads as `...pots...idsource`), coincidental |

The Brotli static dictionary spans approximately **`0x016de000..0x01707000`** inside Potassium.exe, bundled by Rust `brotli-decompr` crate (crate path marker byte-cited @ `0x016de13a..0x016de301`, full brotli data block ending near `0x01704773`). Contains ~13,170 common English words per RFC 7932 §8 (plus HTML attribute fragments and lorem-ipsum tokens). Any grep for `signup`/`verify`/`forgot`/`email`/`password`/`register`/`account`/`tier` inside that range is a **dictionary hit, not a Potassium endpoint**.

### Other common false-positive regions

| Region | Source | Example false-positive |
|---|---|---|
| `0x01498000..0x01538000` | Bundled Roblox Luau type stubs | `TooManyCollaborators: EnumConnectionError`, `EnumInviteState`, `PromptPremiumPurchase`, `EnumSubscriptionExpirationReason`, `EnumHttpError.TooManyRedirects`, `AddItem(..., lifetime: number?)`, `SetRateLimitForRequestType`, `OAUTH: EnumDomainType` — Roblox API surface definitions Potassium exposes to Luau scripts, NOT Potassium's own auth flow |
| `0x01649e00..0x01707000` | reqwest/hyper HTTP header catalog | `referer`, `referrer-policy`, `retry-after`, `set-cookie`, `strict-transport-security` — standard HTTP header names |
| `0x015faa00..0x015fab00` | LLM assistant UI copy | `Too many messages`, `Too much of the conversation was sent at once`, `assistant rejected`, `today's messages used up`, `allowance resets at midnight UTC` — **LLM quota text**, not auth rate-limit |
| `0x01632500..0x01633000` | Numeric digit tables | `429`, `404`, etc. as substrings in incrementing-digit scratch tables |

## 12. 2FA / OTP / TOTP — conclusive absence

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

## 13. Password reset — conclusive absence

| Pattern | ASCII | UTF-16LE |
|---|---|---|
| `forgot` | 1 (Brotli dict) | 0 |
| `/forgot` | 0 | 0 |
| `reset_password` | 0 | 0 |
| `password_reset` | 0 | 0 |
| `/reset` | 0 | 0 |
| `change_password` | 0 | 0 |

**No password-reset flow in client.** Web-portal-only if it exists.

## 14. OAuth / third-party sign-in — conclusive absence

| Pattern | ASCII | UTF-16LE |
|---|---|---|
| `discord.com/oauth` | 0 | 0 |
| `accounts.google.com` | 0 | 0 |
| `github.com/login` | 0 | 0 |
| `discord_id` | 0 | 0 |
| `openid` | 0 | 0 |
| `oauth` | 1 (`OAUTH: EnumDomainType` — Roblox enum) | 0 |

**No OAuth integration.** Potassium accepts username + password only.

## 15. HWID binding timing on wire — confirms F47 + F238

F47 established Potassium collects HWID (CPU brand + volume serial + MachineGuid). F238 confirmed JWT itself has **no `hwid` claim** — token is device-free. The missing question: **when is HWID transmitted?**

String-level evidence in Potassium.exe for `hwid`/`machine_id`/`device_id`/`fingerprint`:

| Pattern | Hits | Context |
|---|---|---|
| `hwid` | 0 | — |
| `machine_id` | 0 | — |
| `device_id` | 0 | — |
| `fingerprint` | 0 | — |
| `MachineGuid` | per F47 — collected by DLL side |

→ The Tauri shell (Potassium.exe) does **not surface HWID as a wire field**. HWID handling lives entirely in the injected DLL per F47, which transmits to server over the injected process's own HTTPS (schannel/libcurl per F129+F240). **No `hwid` field in the `login` request path.**

**Conclusion**: HWID binding, if enforced server-side, is reported out-of-band by the injected `Potassium.dll` (not the launcher), attaching to the authenticated session established via `/login`. Launcher never sees HWID on wire.

## 16. Invite / referral system — conclusive absence

| Pattern | Hits (Potassium.exe) | Context |
|---|---|---|
| `invite` | 31 | All **Roblox** `EnumInviteState` / `ExperienceInviteOptions` / `InviteState` type-definition table bytes (bundled Luau types in region `0x01498000..0x01538000`). None refer to Potassium's own user invites. |
| `referral` | 0 | — |
| `referrer` | 4 | 3 × reqwest HTTP header catalog `referrer-policy`; 1 × Brotli dict |
| `invite_code` | 0 | — |
| `referral_code` | 0 | — |

**No in-binary invite / referral system.** User base growth is web-only.

## 17. Rate-limit error surface — LLM only, not auth

The only "rate-limit"-shaped strings are LLM-assistant copy at `0x0149ad28..0x0149af20`:

- `Your session has expired. Sign out and back in.`
- `in progress`
- `That's today's messages used up. The allowance resets at midnight UTC.`
- `That's today's allowance used up.`
- `Your message is too long to send. Clear it and start again.`
- `Too many messages`
- `Too much of the conversation was sent at once. Clear it and ask again.`
- `The assistant rejected that message.`
- `The model didn't answer.`
- `The model took too long to answer.`
- `The assistant failed (…)`
- `CompletionDiagnostic`

**All of these are chat-assistant quota / refusal strings** (F236 scope: `chat.potassium.pro/chatsrc`). NOT login rate-limit messages. The `/login` handler surfaces only `Incorrect username or password.` on failure — no "too many login attempts" string exists in the binary.

→ **No client-visible login rate-limit UI.** If the server rate-limits `/login`, user sees either `Incorrect username or password.` (misleading) or no response at all. No retry-backoff hint, no "please wait N seconds" copy.

## 18. Account tiers — conclusive absence in launcher

| Pattern | ASCII hits (meaning) |
|---|---|
| `premium` | 10 — all Roblox `PromptPremiumPurchase` / `EnumMembershipType.Premium` type stubs, NOT Potassium tiers |
| `subscription` | 95 — all Roblox `EnumSubscriptionExpirationReason` / `EnumSubscriptionPaymentStatus` / `MarketplaceService:GetSubscriptionInfo` stubs |
| `lifetime` | 5 — Roblox `Debris:AddItem(lifetime)` + `Enum.PartType.Lifetime` + 1 Brotli dict |
| `tier` | 2 — 1 × `missing set after a frontier pattern` (Luau lpeg error) + 1 × Brotli-ish Spanish dict fragment |
| `trial` | 6 — all English dictionary fragments (`industrial`, `terrestrial`) |
| `pro_user`, `pro_tier`, `is_paid`, `plan_name` | 0 | — |

**No tier indicator surfaced in the launcher.** All user capability enforcement must happen server-side — if JWT payload carried `tier`/`plan`/`scope` claim it would show up on login response path; F238 confirmed only `{id, iat, exp}` in JWT so **no client-side tier branch logic**.

## 19. Payment processor — conclusive absence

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

**No payment integration in the launcher.** Payments happen on web portal (`potassium.pro`), not in the Tauri app. The app is a pure *authenticated client* — holds JWT, never sees or renders payment UI.

## 20. Single login flow — byte-cited

Reconstructed call chain across F238 + F243:

1. Tauri UI renders assets `/assets/login-winter-BFGsRurw.svg` (`0x00eed096`) and `/assets/login-bg-BHqJBpQS.jpg` (`0x010ed87f`) in a WebView2 widget.
2. User enters `username` + `password` into the WebView2 form.
3. Frontend calls `invoke("login", { username, password })`.
4. Rust `#[tauri::command] fn login(username: String, password: String) -> LoginResponse` (Tauri cmd descriptor @ `0x15f685b`) POSTs to `https://api.potassium.pro/login` (endpoint URL @ `0x0148aa70`) over `rustls` (TLS stack @ `0x16312ad`).
5. On 401, surfaces `Incorrect username or password.` (byte-cited @ `0x0148aa87`).
6. On 200, deserializes response with serde field set `{ ok, value, error, id, exp, jwt, username }` (dict @ `0x0148a8e4`). `jwt` field contents written verbatim to `bin/user.bin`.
7. For next 72h, all authenticated requests attach the JWT.
8. On expiry → `Your session has expired. Sign out and back in.` (byte-cited @ `0x0149ad28`) → user must re-enter credentials. **No `/refresh` endpoint anywhere.**

**That is the entire client-side account lifecycle.** Everything else — new account creation, 2FA setup, email verification, password reset, payments, tier upgrades — is browser-only on `potassium.pro`.

## 21. TLS / HTTP stack — pure Rust

Rust crates byte-cited from `.rdata` version-tagged strings:

| Crate | Version | File offset | RVA | Role |
|---|---|---|---|---|
| `tauri` | 2.11.2 | 0x00EA197E | 0x00EA317E | Desktop app framework (WebView2 host) |
| `tokio` | 1.52.3 | 0x01489C3F | 0x0148B43F | Async runtime |
| `hyper-util` | 0.1.20 | 0x01489A2A | 0x0148B22A | HTTP client (TLS + proxy tunnel) |
| `rustls` | 0.23.41 | 0x0164C81A | 0x0164E01A | TLS 1.2/1.3 impl |
| `ring` | 0.17.14 | 0x0165672D | 0x01657F2D | Crypto primitives (BoringSSL fork, AES-GCM, ChaCha20-Poly1305, RSA, ECDSA, P-256/P-384) |
| `reqwest` | — | 0x01581dbb | — | HTTP client |
| `rmcp` | — | 0x0093f7e5 | — | MCP server (see §29) |

Additional supporting evidence from the rustls path tokens found in strings:
```
...rustls-0.23.41\src\crypto\mod.rs
...ring-0.17.14\src\rsa\public_key.rs
UnsupportedSignatureAlgorithmForPublicKeyContext
signature_algorithm_id / public_key_algorithm_id
HpkeKeyConfig / config_id / kem_id / public_key / symmetric_cipher_suites   (RFC 9180 HPKE)
NotValidForName                   (cert hostname match failure)
```

**Server trust: standard X.509 chain via rustls + webpki. No embedded pubkey pin, no embedded cert** (scanned for PEM headers `-----BEGIN`, RSA-2048 SPKI `30 82 01 22 30 0D 06 09 2A 86 48 86 F7 0D 01 01 01`, ECDSA P-256 SPKI `30 59 30 13 06 07 2A 86 48 CE 3D 02 01 06 08 2A 86 48 CE 3D 03 01 07`, Ed25519 SPKI `30 2A 30 05 06 03 2B 65 70` — all miss across the whole binary).

→ Attackers MITM-ing Potassium's license server with a fake CA cert the OS trusts would succeed. **There is no pin.**

## 22. Tauri command surface for update

The `check_for_update` Tauri command string is present in two tables:

| VA | Context |
|---|---|
| `0x014894A0` | `compile_moonscript...check_for_update\x00luau_diagnostics\x00download_binaries` — command-name pool |
| `0x015F67C8` | `attach\x00state\x00auto\x00check_for_update\x00app\x00set_mcp_enabled\x00manager\x00enabled\x00port\x00set_always_on_top\x00window\x00on\x00repair_client\x00pid\x00installDir\x00kill_clients\x00pids\x00login\x00username\x00password\x00compile_moonscript\x00engine\x00source\x00download_binaries\x00chat_send\x00messages\x00luau_diagnostics\x00analyzer\x00luau_complete\x00line\x00column` — full __cmd__ + arg-field pool |

**`auto`** field appears as a sibling of `check_for_update` in the arg-field pool — this is the Rust `#[tauri::command] fn check_for_update(auto: bool)` parameter. `auto: true` = silent-startup branch, `auto: false` = user-clicked-button branch.

**`download_binaries`** is a separate Tauri command — triggers the actual download+install phase after `check_for_update` confirms a version delta.

## 23. Update flow — step by step

### 23.1 Install dir resolution

VA `0x0156B7E0`: `LOCALAPPDATAPotassiumLOCALAPPDATA is not set`

Install path = `%LOCALAPPDATA%\Potassium\`. If `LOCALAPPDATA` env var unset → error. No fallback to `ProgramData\` or registry.

### 23.2 Version check — Roblox side

VA `0x0149AACB` + `0x0149AA3D`:
- Fetch `rbxPkgManifest.txt` via libcurl (likely from `setup-aws.rbxcdn.com`)
- `could not fetch the package manifest:` — error prefix
- `the package manifest was empty` — zero-byte handling
- `unknown manifest format; expected "v0", got "%s"` — schema enforcement
- `this deployment is not a WindowsPlayer build` — refuses non-WindowsPlayer deploys

### 23.3 Version check — Potassium side

VA `0x0149AACB`:
- Fetch `https://files.potassium.pro/version`
- Response JSON must contain `versionRoblox` field (target Roblox build)
- `the version response has no 'versionRoblox'` — schema error
- Fetch `https://files.potassium.pro/gui_name` @ `0x0156BAEA`
- `gui_name response is missing 'version'` @ `0x0156BB16`
- `/gui_name` returns obfuscated binary filename for current version (explains random `OpXOyuApWKTlFzrV (1)` install dir — that string is published obfuscated name)
- VA `0x0156BB3D-0x0156BB90`: `Published %s (%c) is not a version number, so no update can be compared against it.` — semver parse failure

Compare pulled Potassium `version` field against bundled constant (semver via `semver-1.0.28` crate — strings at `0x0172548E` et al).

### 23.4 Download

VA `0x0156B554` + `0x0156B5B5`:
- `https://files.potassium.pro/resource` — binary payload URL
- `https://files.potassium.pro/hashes` — SHA256 integrity list URL
- Managed files: `Potassium.dll`, `Potassium.exe`, `Decompiler.exe`
- Response JSON must contain `versionPotassium` field
- `resource response is missing 'version'` + `version response is missing 'versionPotassium'`

UI events emitted during download (VA `0x0148A408-0x0148A528`):
- `repair-progress` — repair-branch event
- `manifest` — manifest-parse stage
- `update-progress` — overall update progress
- `download-progress` — per-file download progress
- `ready` / `downloading` — state enum

Temp dir: `potassium_update_<rand>\` (prefix at VA `0x0148A420` and `0x0156BA90`). Archive lands as `update.zip` (VA `0x0156BB91`) and unpacks into `unpacked\`.

**Zip Slip guard**: `update archive contains an unsafe path: %s` (VA `0x0156BBA3`) — rejects traversal-encoded paths.

### 23.5 Integrity verification

- **No standalone signature verify** — grepped every variant (`verify_signature`, `pk_verify`, `signify`, `Minisign`, `verify.rs` body, `trusted_key`): ZERO hits in update-related code paths. Only `verify.rs` hit is `rustls-0.23.41\src\webpki\verify.rs` (TLS cert verification).
- **No separate `.sig` file** (grep for `.sig` returns zero hits in updater path).
- **TLS is the only integrity layer**: rustls `WebPkiServerVerifier` (VA `0x01648628`) with cert chain validation (not pinning). F138 found Google Trust Services WE1 — standard CA path, not SPKI-pinned via this binary.
- **SHA256 integrity list** from `/hashes` — scheme is consistent one-file-per-line or JSON map (format not observable without a sample response). Hashes verified post-download, pre-rename-into-place.

Confirmed crypto stack: pure Rust `ring-0.17.14` + `rustls-0.23.41` + `rustls-pki-types-1.15.0` + `hyper-util-0.1.20`. **No mbedTLS in Potassium.exe** (F49's mbedTLS pk_verify finding was in `Potassium.dll`, not the launcher).

### 23.6 ZIP format verification

VA `0x015AC6B4` and neighbors: `Invalid digital signature header PK`, `Invalid EOCD64: inconsistent length`, `Invalid EOCD64: inconsistency with Locator data`, `Could not find EOCD64`, `Multi-disk ZIP files are not supported`. Full ZIP64 parse, strict validation.

### 23.7 Defender detection + user prompt

VA `0x0156B6B0-0x0156B785`:
- `os error 225` = Windows `ERROR_VIRUS_INFECTED` (0xE1)
- `contains a virus.`
- `Couldn't download %s:`
- `Windows Defender flagged %s and removed it. Add Potassium's folder to Defender's exclusions, then try again.`

This is the "Injector not found. Turn off your antivirus and restart Potassium." message mechanism. The `%s` is filled with the file being downloaded (e.g., `Potassium.exe`, the inner 14.5MB binary flagged as `Trojan:Win64/Zusy.CH!MTB`).

### 23.8 Telemetry

VA `0x0156BFF8`: `https://telemetry.potassium.pro/v1/re-events`

Phones home on reverse-engineering events. Context string identifies it as a Rust `thread::spawn` call — telemetry fired from worker thread off main event loop. Error on failure to spawn goes to `[rust]\toolchains\stable-x86_64-pc-windows-msvc\lib\rustlib\src\rust\library\std\src\thread\functions.rs`. The `re-events` naming suggests signal types include RE detection, debugger attach, Defender flag, download failure.

## 24. Trigger — automatic vs manual

**Both**: the `auto: bool` arg to `check_for_update` encodes two call modes. Evidence for automatic startup trigger:

1. `auto` field adjacent to `check_for_update` in Tauri arg pool
2. **No separate `autostart` / `on_startup` crate or hook** found — auto path is in Rust code around `check_for_update(auto: true)`
3. **No `tauri-plugin-updater`** — custom implementation, not stock Tauri updater (which would surface `tauri_plugin_updater` strings — zero hits across 28.5MB)
4. **No periodic/interval timer** for update checks (`periodic`=0 hits, `interval` strings are all tokio IO or Roblox APIs)

Inferred flow: on Tauri `setup` callback, launcher invokes `check_for_update(auto: true)` once. Subsequent manual checks via UI button invoke `check_for_update(auto: false)`.

`download_binaries` is a separate command — not auto-invoked, requires explicit button click after version delta is surfaced.

## 25. Version schema reconstruction

From error strings:

```
GET https://files.potassium.pro/version
  → { "versionRoblox": "<roblox-build-id>", "versionPotassium": "<potassium-semver>" }

GET https://files.potassium.pro/gui_name
  → { "version": "<potassium-semver>", "<obfuscated-name>": "..." }
    (one response field = the random dir name; e.g. "OpXOyuApWKTlFzrV")

GET https://files.potassium.pro/resource
  → { "version": "<potassium-semver>", "versionPotassium": "<same>" }
    (response body = signed URL to update.zip, or zip bytes themselves)

GET https://files.potassium.pro/hashes
  → one-line-per-file SHA256 list (format not observable at rest)
```

Managed files from `0x0156B590`: `.dll\x00Potassium.dll\x00.exe\x00Potassium.exe\x00Decompiler.exe` — per-extension dispatch, three files.

## 26. Decompiler.exe clarification — Moonscript engine

VA `0x0148A528`: `MoonScript engine failed to initialize`.

Combined with F225's pending open of `bin\Decompiler.exe` (2.8 MB), this strongly suggests `Decompiler.exe` is actually a **Moonscript→Luau transpiler**, not a Luau decompiler. The `compile_moonscript` Tauri command (VA `0x014894A0`) shells out to it.

## 27. SHA256 CSP SRI pins — not update-signing

VA `0x01486A58`:
```
'sha256-X+kGX93kNdXXhcrn3KgenMOf1R5/FfEi7F6kqz6MLTs='
'sha256-qY2Ah/TaGMwC8K4sBDxyuapaWw1rBoAfcmpOV4zdUX0='
'sha256-+73Dkig8po39ry7YwsXiJeITbpk6I2Thay7lKPfLBl4='
```

Nearby context at `0x01486B48`: `error while building tauri application` — these are **Content-Security-Policy SubResource-Integrity hashes for WebView2 inline scripts** (Tauri `csp` config). NOT update-signing pubkeys.

## 28. Boot order (reconstructed)

1. **UAC elevation** — manifest `<requestedExecutionLevel level="requireAdministrator">` embedded in `.rsrc` @ raw `0x1B21873`. Windows shows UAC prompt before any Tauri code runs.
2. **CRT + Tauri init** — standard MSVC main → `tauri::Builder::default()`.
3. **Load `user.bin`** — read 155 bytes from install dir; parse JWT; check `exp` vs system clock.
4. **If expired / missing** → open Monaco WebView2 login form → POST `https://api.potassium.pro/login` with `{"username":"...", "password":"..."}` → store new JWT bytes to `user.bin`.
5. **GET `https://files.potassium.pro/version`** — compare semver to this binary's embedded `potassium_update_` constant; prompt self-update if drift.
6. **GET `https://setup-aws.rbxcdn.com`** — probe current Roblox ClientVersionUpload to confirm host build still matches offsets the dll was built against.
7. **Compute HWID** via DeviceIoControl (DLL-side per F47), expose as `gethwid()` in the Luau sandbox.
8. **User clicks Execute** → fork injection flow for `bin/Potassium.dll` into RobloxPlayerBeta (manual-map; separate RE scope — see F11/F173 for the IAT resolver that runs post-inject inside the host process).
9. **POST `telemetry.potassium.pro/v1/re-events`** — fire-and-forget events per injection / script-exec cycle.

## 29. MCP server surface (cross-link)

`.rdata` reveals Potassium.exe hosts an **MCP (Model Context Protocol) server** for AI IDE integration:

```
0x0148A238 "claude-codeClaude CodecodexCodexcursorCursorvscodeVS CodePotassium"
0x0148A5B0 "BearerA valid Potassium MCP bearer token is required.src\mcp.rs"
0x0149A120 "protocolVersioncapabilitiesclientInforesultprogressTokenprogresstotalrequestIdreasonstruct JsonRpcRequesttextimageaudiotool_usetool_result"
0x01498DF0 "UnsupportedKeyEmptyTokenInvalidFormat...tokio-1.52.3\src\io\read_buf.rs"
```

→ Potassium exposes a WebSocket/HTTP MCP endpoint on localhost that Claude Code / Codex / Cursor / VS Code can connect to, authenticated with a bearer token. Lets AI tools drive the Luau analyzer and Roblox decompiler. **Orthogonal to license comms** but notable for product architecture. See `cmds-mcp/mcp-server.md` for the full F226+F287 walk.

## 30. Install layout (byte-cited from PowerShell)

```
C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\
├── Potassium.exe              28,502,528 B   SHA256 f598bb94...  2026-11-29 08:41
└── (plus .WebView2 cache, autoexec.lnk, scripts.lnk, workspace.lnk,
     msvcp140.dll, vcruntime140*.dll, WebView2Loader.dll — all at `OpXOyuApWKTlFzrV\` root,
     NOT the (1) sibling; the (1) folder appears to be a separate drop with only the .exe)

C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\
├── autoexec.lnk, scripts.lnk, workspace.lnk, msvcp140.dll, vcruntime140*.dll, WebView2Loader.dll
├── bin\
│   ├── Potassium.dll    10,548,736 B  (the REd dll)
│   ├── Decompiler.exe    2,788,352 B  (Moonscript→Luau transpiler, NOT Luau decompiler)
│   ├── data.json, settings.json, tabs.json
│   ├── user.bin               155 B  (the JWT stored this session)
│   ├── monaco\                       (Monaco editor static assets)
│   └── themes\
├── Potassium.exe.WebView2\            (WebView2 user data — Chromium profile cache)
└── scripts\
```

Shipping files in real install:

| File | Size | Role |
|---|---|---|
| `Potassium.exe` | 28,502,528 | Tauri launcher |
| `bin\Potassium.dll` | 10,582,016 | In-process executor runtime |
| `bin\Decompiler.exe` | 2,788,352 | Moonscript engine |
| `msvcp140.dll`/`vcruntime140.dll`/`vcruntime140_1.dll` | — | MSVC runtime |
| `*.lnk` | — | `autoexec.lnk`, `scripts.lnk`, `workspace.lnk` → shortcuts |

Potassium.exe is normally run from the root of the install folder next to `WebView2Loader.dll`; it loads `bin\Potassium.dll` + `bin\Decompiler.exe` + `bin\user.bin` + Monaco UI from `bin\monaco\`.

## 31. Negative scans (what Potassium.exe does NOT ship)

| Looked for | Encoding | Result |
|---|---|---|
| PEM `-----BEGIN` any type | plain ASCII | MISS (entire 28 MB) |
| RSA-2048 SPKI header `30 82 01 22 30 0D ...` | DER bytes | MISS |
| ECDSA P-256 SPKI header | DER bytes | MISS |
| Ed25519 SPKI header | DER bytes | MISS |
| `MachineGuid` | plain + wide | MISS |
| `wmic` / `WMI` | plain | MISS |
| `SMBIOS` | plain | MISS |
| `winhttp` / `wininet` in imports | IAT | MISS |
| Discord webhook URLs (`discord.com/api/webhooks/`) | plain | MISS |

## 32. Phase C implications for CorvusExec

### 32.1 Mirror Potassium's launcher auth surface — one Tauri command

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
- Signup / reset / 2FA all live on web portal (saves hundreds of KB of Tauri surface).
- Match Potassium's JWT 72h server-signed expiry, device-free.
- HWID binding, if needed, enforced via injected DLL out-of-band (F47 pattern).
- No in-launcher payment integration: payments on web.

**Smallest possible auth surface** — one command, one endpoint, one error string.

### 32.2 Auto-update parity recipe

| Element | Potassium | CorvusExec recipe |
|---|---|---|
| Install dir | `%LOCALAPPDATA%\Potassium\` | `%LOCALAPPDATA%\CorvusExec\` |
| Update endpoint | `/version` + `/gui_name` + `/resource` + `/hashes` | mirror — 4 endpoints |
| Version schema | `versionRoblox` + `versionPotassium` fields | swap name: `versionRoblox` + `versionCorvus` |
| Integrity | TLS-only + SHA256 `/hashes` list | match (no pointless Ed25519/Minisign layer) |
| Transport | pure-Rust rustls+hyper (no mbedTLS in launcher) | match (CorvusExec `corvus_external` is already Rust-Tauri) |
| ZIP format | strict ZIP64 via Rust crate | match |
| Zip Slip guard | `update archive contains an unsafe path:` reject | match |
| Trigger | `check_for_update(auto: bool)` — auto on startup + manual button | match |
| Defender detection | `os error 225` → "Add folder to exclusions" prompt | match (CorvusExec will also get flagged) |
| Telemetry | opt-in off-thread `thread::spawn` to `/v1/re-events` | optional; skip for now |

Phase C's `runtime.dll` has **zero updater surface** — all update code is in `corvus_external` (matches Potassium's layering).

### 32.3 Hybrid architecture summary

**Spare the dll the kitchen sink.** All ~28 MB of Rust-stdlib + hyper + rustls + Monaco ipc bloat lives in `.exe`. Injected `.dll` stays lean — this is why Potassium.dll has XOR-C4'd IAT, zero winhttp, zero plaintext endpoint strings.

License comms stay in external layer — **never add winhttp/wininet/schannel imports to `runtime.dll`**. Our Rust Tauri `corvus_external` already carries rustls+hyper via `reqwest`; match that posture.

## 33. File-offset quick-reference index

| Literal | file | RVA |
|---|---|---|
| `https://api.potassium.pro/login` | 0x148AA68 | 0x148C268 |
| `Incorrect username or password.` | 0x148AA87 | 0x148C287 |
| `Login succeeded but no session token was returned.` | 0x148AB28 | 0x148C328 |
| `preferred_username` | 0x148AB5A | 0x148C35A |
| `https://setup-aws.rbxcdn.com` | 0x149A9F0 | 0x149C1F0 |
| `https://files.potassium.pro/version` | 0x149AAFB | 0x149C2FB |
| `https://files.potassium.pro/resource` | 0x156B554 | 0x156CD54 |
| `https://files.potassium.pro/hashes` | 0x156B578 | 0x156CD78 |
| `https://files.potassium.pro/gui_name` | 0x156BAEA | 0x156D2EA |
| `https://telemetry.potassium.pro/v1/re-events` | 0x156BFF8 | 0x156D7F8 |
| `Authorization: ` | 0x15A7799 | 0x15A8F99 |
| `Bearer` | 0x148A5B0 | 0x148BDB0 |
| `user.bin` | 0x148A905 | 0x148C105 |
| `Your session has expired. Sign out and back in.` | 0x149AD28 | — |
| `gethwid` | 0x156A90D | 0x156C10D |
| `NtDeviceIoControlFile` | 0x1A2A352 | 0x1A2BB52 |
| `DeviceIoControl` | 0x1A2A354 | 0x1A2BB54 |
| `ring-0.17.14` | 0x165672D | 0x1657F2D |
| `rustls-0.23.41` | 0x164C81A | 0x164E01A |
| `tauri-2.11.2` | 0xEA197E | 0xEA317E |
| `hyper-util-0.1.20` | 0x1489A2A | 0x148B22A |
| `tokio-1.52.3` | 0x1489C3F | 0x148B43F |
| `HpkeKeyConfig` | 0x1635D28 | 0x1637528 |
| `check_for_update` cmd-name pool | 0x14894A0 | — |
| `check_for_update` full arg pool | 0x15F67C8 | — |
| `MoonScript engine failed to initialize` | 0x148A528 | — |
| `LOCALAPPDATAPotassium...` | 0x156B7E0 | — |
| `update archive contains an unsafe path: %s` | 0x156BBA3 | — |
| `Windows Defender flagged %s and removed it.` | 0x156B6B0 | — |
| `requireAdministrator` (manifest) | 0x1B21873 | (in .rsrc, no .rdata RVA) |
| CSP SRI hashes (3× sha256 base64) | 0x1486A58 | — |

## 34. Open items (follow-up forks)

- **F235 (live)**: expand each endpoint's request/response schema with network capture
- **F225 (live)**: confirm `Decompiler.exe` = Moonscript engine (not Luau decompiler) via direct byte walk
- **F236 (live)**: walk `https://chat.potassium.pro/chatsrc` LLM backend
- **F232 (done)**: `telemetry.potassium.pro/v1/re-events` payload — confirmed Potassium phones home when it detects RE / debugger
- Byte-cited `/hashes` response format (one-line SHA256 vs JSON map) — requires live network capture or downloaded sample
- Byte-cited `/resource` payload shape (direct zip bytes vs 302 redirect to signed URL) — same limitation
- `files.potassium.pro/hashes` integrity manifest schema
- Signup / 2FA on server side — unreachable from binary alone
- Payment flow — unreachable from binary alone
- gethwid() function body walk → resolve exact IOCTL + DMI table used (F178-ish, DLL-side)
- Locate Potassium.dll manual-map call site inside Potassium.exe .text (F174 extension)
- Tauri IPC command list + Luau sandbox ↔ Rust bridge surface (F175 extension)
- MCP JSON-RPC method enumeration from src\mcp.rs path context (covered in cmds-mcp/mcp-server.md)

— Account flow & auto-update consolidated, 2026-11-30.
