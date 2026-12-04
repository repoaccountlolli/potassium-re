# Extra1: Potassium config and token files, decoded

Date: 2026-11-30. Scope: three files only. Read-only. No raw token bytes, JWT signature, or mcp-token bytes are recorded here.

## 1. user.bin (JWT wrapper)

Path: `C:\Users\dasti\AppData\Roaming\com.pot.potassium-tauri\user.bin`
Size: 184 B. LastWriteTime 2026-11-29 08:41:31.

Structure (byte-cited from the read this session):
- File is UTF-8 JSON, one object, two keys: `jwt` (string, JWT), `username` (string).
- JWT is 3 dot-separated base64url segments: header, payload, signature (43 chars).

Header (decoded from segment 1):
- `alg`: `HS256`
- `typ`: absent

Payload (decoded from segment 2):
- `id`: `691b6338b672c930902eb2fc` (24 hex chars, MongoDB ObjectId shape, verified by regex)
- `iat`: `1795938091` = 2026-11-29T07:41:31Z
- `exp`: `1796197291` = 2026-12-02T07:41:31Z
- TTL: `exp - iat` = 259200 s = 72 h = 3 days
- No `iss`, `sub`, `aud`, `jti`, or `nbf` claims present.

Derived:
- ObjectId embedded timestamp (first 4 bytes of `id`) = 2025-11-17T18:02:32Z. This predates `iat` by about one year. Meaning not verified here; likely the account-creation time, but that is an inference, not read from the server.
- At read time (2026-11-30 09:50 UTC) the token is not expired; it expires 2026-12-02 07:41:31Z.
- Issuer is not stated in the token. No `iss` claim.

Signature: not verified (HS256 secret is server-side). Segment 3 is 43 b64url chars = 32 bytes, consistent with HMAC-SHA256 output length. Bytes not recorded.

## 2. mcp-token (opaque)

Path: `C:\Users\dasti\AppData\Roaming\com.pot.potassium-tauri\mcp-token`
Size: 43 B. LastWriteTime 2026-08-24 21:19:33.

Measured:
- All bytes ASCII (0x00-0x7F).
- Charset matches `^[A-Za-z0-9_-]+$` (base64url alphabet, no padding, no newline).
- Decoded length: 32 bytes (after base64url to base64 with padding).
- Shannon entropy of decoded bytes: 4.938 bits/byte over 32 samples. Max possible for 32 samples is 5.0.
- Distinct byte values among the 32 decoded bytes: 31.
- Entropy of the ASCII text itself: 4.833 bits/char, 31 distinct chars.
- No recognizable prefix (`pk_`, `mcp_`, `sk_`, `tok`).
- First decoded byte does not look like a version byte (value 22 is not below 8).

Classification:
- Consistent with uniform random 32 bytes (256-bit secret). 32 samples is too few to prove randomness; the entropy and distinct-count readings are both what a random 256-bit value gives.
- No visible structure: no version byte, no length prefix, no embedded text.
- Probable kind: bearer / session secret for the local MCP endpoint. Ed25519 public key is less likely (no 32-byte structure check possible here, and a public key would not be stored as a bearer token). Not verified against any consumer code in this session.

Raw decoded bytes: not recorded (credential).

## 3. settings.json

Path: `C:\Users\dasti\AppData\Local\Potassium\settings.json`
Size: 28 B. LastWriteTime 2026-07-16 21:43:47.

Exact content (line endings CRLF, 0D 0A; no BOM; no trailing newline):

```
{
    "menu_keybind": 45
}
```

Hex: `7B 0D 0A 20 20 20 20 22 6D 65 6E 75 5F 6B 65 79 62 69 6E 64 22 3A 20 34 35 0D 0A 7D`

Key classification:
- `menu_keybind` (integer 45). Stores a numeric key code for the menu toggle. 45 decimal = 0x2D. Whether 0x2D is a Win32 virtual-key code (VK_INSERT per the Win32 VK table) is not verified in this session; the value is a plain integer, not a string or key name.
- Only one key. Not a theme file (the task's guess of `{"theme":"dark"}` was wrong; the file is 28 B and contains `menu_keybind`).

## Not touched

- No other files read or written beyond the three targets.
- No network, no upload, no hash sent anywhere.
- Output file is the only write.
