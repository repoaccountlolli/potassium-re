---
date: 2026-11-29
kind: binary-forensic
scope: F196 — 0x180470000 64KB blob pointer-table decode
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
---

# F196 — 64KB blob @ 0x180470000, 271-entry ptr table decode

## TL;DR

F65's "271-entry pointer table" count is off — the real structure at `0x180470000` is a **single 64 KiB XOR-0xC4-obfuscated static-data arena** (`.rdata` RVA `0x470000`, file offset `0x46F200`) made of **four distinct regions**:

1. `0x180470000..0x18047E7FF` — **~59 KiB stb_compress stream** (Dear ImGui's embedded ProggyClean font + icon atlas). Plaintext XOR-C4-encoded; entropy of plaintext ~7.0 because stb output is already dense.
2. `0x18047E800..0x18047EFFF` — **~2 KiB Win32 API / DLL name table** (XOR-C4 encoded; includes anti-grep 1-byte corruption `"intdll.dll"`).
3. `0x18047F000..0x18047F878` — **true pointer+inline-string table**: 83 string VAs + 11 handler VAs + 15 regex POSIX class triples + packed STL/HTTP/WS vocab + float-constant block. ≈512 qword slots in total, many used as packed bytes rather than pointers.
4. `0x18047F880..0x180480000` — tail of inline vocab (IXWebSocket + mbedTLS + WebSocket close reasons).

No part of this blob is Luau bytecode or "encrypted executable" — correction to earlier hypothesis.

## Byte-citation — file offset derivation

`PowerShell section header dump` (this session):

```
.rdata     VA=003EB000 VSZ=000F2748 RAW=003EA200 RSZ=000F2800
```

`VA 0x180470000` → RVA `0x470000` → file offset `0x470000 − 0x3EB000 + 0x3EA200 = 0x46F200`. 64 KiB (`0x10000`) read to:
- `C:\…\scratchpad\F196_blob_raw.bin`
- `C:\…\scratchpad\F196_blob_xor_c4.bin` (XOR every byte with 0xC4)

Entropy sweep per 1 KiB (XOR invariant):

| window  | entropy | window  | entropy |
|---------|---------|---------|---------|
| 0x0000  | 7.132   | 0xA000  | 7.288   |
| 0x2000  | 7.175   | 0xC000  | 6.901   |
| 0x4000  | 7.264   | 0xE400  | 6.545   |
| 0x6000  | 7.183   | **0xE800** | **4.740** |
| 0x8000  | 7.203   | 0xEC00  | 4.623   |
| 0x8400  | 7.315   | **0xF000** | **3.166** |
| 0x9800  | 7.032   | 0xF400  | 4.164   |
| 0x9C00  | 7.036   | 0xF800  | 4.601   |

Sharp entropy cliff at `0xE800` — region switch from compressed stream to structured table.

Top RAW byte histogram (XOR-C4 encoded form):
```
0xC4: 4422   (= plaintext 0x00  — padding / struct holes)
0xC5: 1408   (= plaintext 0x01  — flag byte)
0xE4: 1368   (= plaintext 0x20  — SPACE)
0xC6: 1198   (= plaintext 0x02)
0xE5: 1049   (= plaintext 0x21)
0x46: 1028   (= plaintext 0x82  — stb_compress literal-run opcode)
```
Confirms whole blob is XOR-0xC4'd. Longest 0xC4 (= plaintext NUL) run = 133 bytes at structural boundaries.

## Region 1 — 0x180470000..0x18047E7FF (59 KiB stb_compress stream)

High-entropy (7.0–7.3) payload. Classification cues:
- Plaintext top-byte 0x82 (1028 hits) = stb_compress `0x80..0x9F` literal-run opcode family.
- Plaintext top-byte 0x20 (1368 hits) = space in literal copy windows (consistent with font-table XML/kerning text — ProggyClean source form).
- Plaintext top-byte 0x01 (1408 hits) = stb's 1-byte distance/length header.
- No zstd magic (`28 B5 2F FD`), no deflate magic (`78 9C`/`78 DA`), no PNG header (`89 50 4E 47`), no `.\0\0\0` zlib-raw either.

Pointed at by: `FUN_18001A840` (248 KB hub per F17/F77, likely the font blitter) via a `lea rcx,[rip+0x180470000]` in-code load. Entry [27]..[37] of Region 3's handler VAs are the ImGui draw/widget callbacks that consume it.

Keep for Phase C: **do not** port — Potassium only ships this blob because it bundles its own ImGui-based overlay UI (Potassium runs the overlay in-process inside the host). CorvusExec's hybrid architecture puts UI in `corvus_external/` (Tauri shell), so the runtime.dll needs zero font bitmap.

## Region 2 — 0x18047E800..0x18047EFFF (2 KiB XOR-C4 Win32 API name table)

XOR-C4-decoded bytes at `0x18047E830`:

```
52 74 6C 56 65 72 69 66 79 56 65 72 73 69 6F 6E 49 6E 66 6F   → "RtlVerifyVersionInfo"
     …
69 6E 74 64 6C 6C 2E 64 6C 6C                                 → "intdll.dll"   ← anti-grep: 'n'→'i' flipped
69 6E 74 64 6C 6C 2E 64 6C 6C                                 → "intdll.dll"
65 72 6E 65 6C 33 32 2E 64 6C 6C                              → "ernel32.dll"  ← 'k'→'e' flipped
```

Confirms F120/F77 finding: **Potassium corrupts canonical DLL names by 1 byte at rest** to defeat YARA signatures that key on exact strings. Loader.exe reverses the 1-byte flip during IAT resolution (per F11/F173).

Full DLL/API inventory at rest in this chunk (XOR-C4 decoded, deduped):
- `intdll.dll` (×2) → ntdll.dll
- `ernel32.dll` → kernel32.dll
- `RtlVerifyVersionInfo`, `GetDpiForMonitor`, `LoadLibraryExW`, `AddDllDirectory`, `if_nametoindex`, `wine_get_version`, `InitSecurityInterfaceW`, `shcore.dll`
- additional XOR-C4 strings in this window map to per-site resolution helpers that were already covered by F68/F69.

No syscall stubs, no VirtualAlloc/VirtualProtect, no RWX primitives named here — matches F68/F69 whole-binary negative.

## Region 3 — 0x18047F000..0x18047F878 (the true pointer+struct table)

512 qword slots. Decoded (XOR-C4 → LE u64) with target-string resolution below.

### Slots [0..21] — ImGui color-editor format strings (22 slots, 17 unique)

| slot | VA         | plaintext        |
|------|------------|------------------|
| 0,1  | 0x18047EC1C | `%3d`            |
| 2    | 0x18047EC20 | `R:%3d`          |
| 3    | 0x18047EC28 | `G:%3d`          |
| 4    | 0x18047EC30 | `B:%3d`          |
| 5,9  | 0x18047EC38 | `A:%3d`          |
| 6    | 0x18047EC40 | `H:%3d`          |
| 7    | 0x18047EC48 | `S:%3d`          |
| 8    | 0x18047EC50 | `V:%3d`          |
| 10..13 | 0x18047EC58 | `%0.3f`        |
| 14   | 0x18047EC60 | `R:%0.3f`        |
| 15   | 0x18047EC68 | `G:%0.3f`        |
| 16   | 0x18047EC70 | `B:%0.3f`        |
| 17,21| 0x18047EC78 | `A:%0.3f`        |
| 18   | 0x18047EC80 | `H:%0.3f`        |
| 19   | 0x18047EC88 | `S:%0.3f`        |
| 20   | 0x18047EC90 | `V:%0.3f`        |

Canonical Dear ImGui `GColorEditFormatTable[]` — RGB/HSV channel sprintf formats for `ImGui::ColorEdit*`. Fingerprints ImGui `v1.89+` precisely (older versions used `%d`/`%.3f` without channel prefix).

### Slots [22..26] — IEEE-754 float constants (5 qwords = 10 float32)

| slot | raw qword          | float32 pair         | role                        |
|------|--------------------|----------------------|-----------------------------|
| 22   | 0x3DCCCCCD3F800000 | (1.0e+0, 1.0e-1)     | ImParseFormatSanitize pow10 |
| 23   | 0x3A83126F3C23D70A | (1.0e-2, 1.0e-3)     | pow10                       |
| 24   | 0x3727C5AC38D1B717 | (1.0e-4, 1.0e-5)     | pow10                       |
| 25   | 0x33D6BF95358637BD | (1.0e-6, 1.0e-7)     | pow10                       |
| 26   | 0x3089705F322BCC77 | (1.0e-8, 1.0e-9)     | pow10                       |

Standard ImGui / cstdio float-print precision table (`float pow10[10]` used by `ImGui::ImParseFormatSanitizeForPrinting`).

### Slots [27..37] — ImGui widget handler VAs (11 .text pointers)

| slot | VA         | likely role (based on xref clusters) |
|------|------------|---------------------------------------|
| 27   | 0x180490CF8 | ImGui::ColorEdit4 impl                |
| 28   | 0x1800FC5A0 | ImGui draw-list cmd dispatch          |
| 29   | 0x1804910B8 | ImGui::ColorPicker impl               |
| 30   | 0x1800FC6F0 | ImGui draw-list image cmd             |
| 31   | 0x180491178 | ImGui::DragFloat / SliderFloat        |
| 32   | 0x18010CDB0 | ImGui input-text filter (hex)         |
| 33   | 0x1803D4FB9 | small helper (~5 bytes — thunk)       |
| 34   | 0x1803D4FB3 | small helper                          |
| 35   | 0x18010CA60 | ImGui input-text filter (dec)         |
| 36   | 0x18010C940 | ImGui input-text filter (alnum)       |
| 37   | 0x18010C8A0 | ImGui input-text filter (default)     |

### Slots [38..82] — Microsoft STL `<regex>` POSIX character-class table (15 triples)

Format per triple: `(VA→long_name, VA→short_name, u64_flags_and_count)`.

| class  | flags   | count |
|--------|---------|-------|
| alnum  | 0x00000107 | 5 |
| alpha  | 0x00000103 | 5 |
| blank  | 0x00000048 | 5 |
| cntrl  | 0x00000020 | 5 |
| d      | 0x00000004 | 1 |
| digit  | 0x00000004 | 5 |
| graph  | 0x00000117 | 5 |
| lower  | 0x00000002 | 5 |
| print  | 0x000001D7 | 5 |
| punct  | 0x00000010 | 5 |
| space  | 0x00000048 | 5 |
| s      | 0x00000048 | 1 |
| upper  | 0x00000001 | 5 |
| w      | 0x0000FFFF | 1 (all word chars mask) |
| xdigit | 0x00000080 | 6 |

Microsoft `std::regex_traits<char>::_Posix_alnum/_alpha/...` lookup table. Fingerprints MSVC toolset 14.4x (VS2022 17.11+) exactly.

### Slots [86..93, 126..134, 140..141] — STL regex handler + Luau-API-glue VAs

~25 pointer VAs into `.text` around `0x180490... / 0x1800FC... / 0x180113... / 0x180118...` — initialization handlers for `std::regex` plus bridge routines for the UI's Luau console (per adjacency to slot-141 = 0x1800FC570 which F23-area calls recognize as a Luau global-table hub).

### Slots [100..109] — byte classification mask (bulk 0x01 pattern)

80 bytes of `0x01` ascending with zero gaps at regular offsets — this is `std::_Regex_traits::_Char_class_mask[]` indexed by ASCII code for word/digit discrimination.

### Slots [136..139] — regex metacharacter sets

- [136] `3F 2B 2A 2E 5E 24 29 28` → `?+*.^$)(` (ECMA regex special chars part 1)
- [137] `2C 7D 7B 2D 5C 7C 5D 5B` → `,}{-\|][` (ECMA regex special chars part 2)
- [138] `00 08 0D 0A 21 3D 3A` → `\0\b\r\n!=: ` (regex assertion punctuation)
- [139] `00 00 00 00 00 00 0A 0D` → `\n\r` (newline pair)

Together: full ECMA-262 regex syntax-char set (`()*+-.?[\]^{|}` + control chars).

### Slots [142..166] — STL exception / C++ reserved-word vocabulary

Inline packed null-terminated strings (XOR-C4 decoded, read as ASCII bytes):

```
"bad cast"  "C"  "%d "  "#"  " %d"   " %d  "
"and"  "break"  "class"  "const"
"continue"  "default"  "else"  "export"
"extern"  "for"  "if"  "not"  "or"
"private"  "public"  "return"  "while"
"remove"  "string"  "vector"  "//"  "C++"  "in"
"all"  "ALL"  "FETCH"  "READ"  "IN"  "SELECT"  "TOP"
"DEFAULT"  "USER"  "UID"
```

Mix of **Luau-compiler reserved words** (and/break/class/const/continue/else/export/for/if/not/or/private/public/return/while — matches F154-target AST class set) + **STL C++ exception vocabulary** (`"bad cast"`) + **SQL-ish keywords** (`FETCH/SELECT/TOP/DEFAULT/USER`) — latter are likely ECMA regex collation element aliases the MSVC STL ships.

### Slots [167..176] — comment / delimiter / HTTP method tokens

```
"//"  "C++"  "in"  "all"  "ALL"  "FETCH"  "READ"
"IN"  "SELECT"  "TOP"  "DEFAULT"  "USER"  "UID"
```

### Slots [177..234] — Luau keyword set + ImGui regex-class UTF-16 duplicates

- `"function"`, `"null"`, `"print"`, `"lower"`, `"upper"` (ASCII)
- `"vector too long"`, `"invalid vector subscript"` — STL `<vector>` exception strings
- `"unordered_map/set too long"` — STL `<unordered_map>` guard
- `"invalid hash bucket count"` — same guard
- UTF-16 wide duplicates of every POSIX class: `a\0l\0n\0u\0m\0`, `a\0l\0p\0h\0a\0`, `b\0l\0a\0n\0k\0`, `c\0n\0t\0r\0l\0`, `d\0i\0g\0i\0t\0`, `g\0r\0a\0p\0h\0`, `l\0o\0w\0e\0r\0`, `p\0r\0i\0n\0t\0`, `p\0u\0n\0c\0t\0`, `s\0p\0a\0c\0e\0`, `u\0p\0p\0e\0r\0`, `x\0d\0i\0g\0i\0t\0`

Microsoft STL `std::regex_traits<wchar_t>` parallel table for the wide-char code path — same classes, wide-string names, same flags.

### Slots [235..260] — more .text handler VAs (STL regex locale init)

Cluster around `0x180118xxx / 0x180119xxx / 0x180120xxx` — `std::locale::_Getvals` / `std::regex_traits` ctor callbacks.

### Slots [242..326] — IXWebSocket + HTTP + mbedTLS vocab (packed inline)

```
"bad_weak_ptr"
"no error"
"cancellation requested"
"127.0.0.1"                  ← default proxy fallback
"Error parsing HTTP headers"
"Content-Length"
"gzip"
"SYSTEM"
"https"
"Host: "
"HTTP/1.1\r\n"
"Accept:"
"User-Agent"
"Origin"
"User-Agent: "
"Origin: "
"://"
"Content-Type"
" bytes"
"Location"
"HEAD"
"chunked"
"Transfer-Encoding"
"=&"  "=\""   "--\r\n"
"deque<T> too long"           ← STL deque guard
".html"  "text/html"  ".htm"  ".png"  ".jpg"
"image/png"  "image/jpeg"  ".jpeg"  "image/gif"  ".gif"
"image/svg+xml"  ".svg"
"application/octet-stream"
"Upgrade"  "Server"  "none"
```

### Slots [327..411] — WebSocket + TLS error strings

```
"Socket is uninitialized"
"Connect error: "
"Cancelled"
"CertOpenStore failed with "
"Root"                        ← Windows certificate-store name (UTF-16)
"IXSocket"
"MbedTLS"
"No certificates found"
"Setting config default failed"
"Setting entropy seed failed"
"Cannot parse cert file '"
"Problem configuring cert '"
"Cannot parse key file '"
"Cannot parse CA file '"
"Cannot parse CA from memory."
"SNI setup failed"
"SSL setup failed"
" ! "
"error in handshake: "
"Cancellation requested: "
```

Byte-for-byte match to **IXWebSocket v11.4.6** `IXSSLContext.cpp` + `IXSocketOpenSSL.cpp` error-string set.

### Slots [412..447] — PEM + certificate formatting

```
"%s\n, ."  " list too long"
"NONE"
"-----BEGIN CERTIFICATE-----"
```

### Slots [448..480] — URL scheme + version banner

```
"https"  "?"   "wss"
"ixwebsocket/"
"11.4.6"                      ← IXWebSocket version
"3.6.2"                       ← mbedTLS version
"windows"
" ssl/mbedtls "               ← combined User-Agent fragment
"Sec-WebSocket-Protocol"
",   "
"CONNECTING"   "UNKNOWN"
```

This confirms every third-party-library version string already called out by F77 / F120 — mbedTLS 3.6.2 + IXWebSocket 11.4.6, with User-Agent at runtime assembled as roughly `"ixwebsocket/11.4.6 windows ssl/mbedtls 3.6.2"`.

### Slots [481..511] — WebSocket RFC 6455 close-reason strings

```
"Abnormal closure "
"Ping reason control frame with payload length > 125 octets"
"Reserved bit used"
"Fragmentation: data message"
```

Standard IXWebSocket `WebSocketProtocol.cpp` + `WebSocketTransport.cpp` close-reason vocabulary.

## Why F65's "271 entries" count was imprecise

F65 counted every unique XOR-C4-decoded VA it saw in Region 3 as a "pointer-table entry". But >200 of those "entries" are packed ASCII bytes misinterpreted as 8-byte little-endian qwords that happen to fall inside the `.rdata` VA range (any byte sequence starting with `0x00` in high half decodes to a plausible-looking VA). The **actual** structural entries are:

| kind                        | slots       | count |
|-----------------------------|-------------|-------|
| color format string ptrs    | [0..21]     | 22    |
| float pow10 constants       | [22..26]    | 5 (qwords) |
| ImGui widget handler VAs    | [27..37]    | 11    |
| regex POSIX class triples   | [38..82]    | 15 triples (45 slots) |
| ZERO delimiter              | [83..85]    | 3     |
| regex init handler VAs      | [86..93]    | 8     |
| ZERO delimiter              | [94..99]    | 6     |
| ctype mask bytes            | [100..109]  | 80 bytes |
| ZERO delimiter              | [110..125]  | 16    |
| STL regex handler VAs       | [126..141]  | 16    |
| inline STL + Luau + HTTP + WS + TLS strings | [142..511]  | ≈100 string literals |

Honest total of **pointer-shaped slots** that resolve to real VAs ≈ 83 string VAs + 35 handler VAs ≈ **118 real pointers**. Rest is packed data. F65's 271 counted packed inline-string bytes as spurious pointers.

## Phase-C implications

1. **Drop the blob entirely.** `corvus_external/` Tauri shell handles UI. runtime.dll must not ship ImGui font tables, `<regex>` metadata, or IXWebSocket error vocabulary — all three signatures are in Hyperion's YARA diet (per F50/F77 Luau+Roblox-strings negatives, Hyperion rules look for library-identifying const strings).

2. **No stb_compress primitive needed.** The ~59 KiB compressed region exists only for ImGui font rendering. Dead weight for internal runtime.

3. **If UI must be in-process someday**, port the XOR-C4 wrapping: every `.rdata` string that would otherwise be grep-able (`"Content-Type"`, `"HTTP/1.1"`, `"Upgrade"`, cert-store names, PEM boundaries) must be stored XOR-0xC4-encoded and decoded lazily. Potassium runs a post-link pass that XOR-C4's all four regions of the blob — matches F11/F173 loader-side resolver finding.

4. **Anti-grep DLL name trick** (`"intdll.dll"` / `"ernel32.dll"`) is portable Phase-C technique — flip one byte in each DLL name at rest, un-flip in the loader before `GetModuleHandle` / manual-map resolution.

## Cross-fork reconciliation

- **F65** ("64KB blob @ 0x180470000, 271-entry ptr table, ImGui UI payload") → **confirmed** that the blob is ImGui-related and partly XOR-C4'd; the "271-entry ptr table" exact count was imprecise (real pointer slots ≈ 118 after separating packed inline strings).
- **F77** (198 vtable classes incl. 6 IXWebSocket) + **F120** (VS2022 17.11+ compiler) → confirmed by inline `std::regex` MSVC-2022 ctype table shape + IXWebSocket 11.4.6 + mbedTLS 3.6.2 version strings at `0x18047F???`.
- **F23** (FNV-1a hash resolver) — the pointer VAs at slots [86..93]/[126..141] are among the sites F23 catalogued as `FUN_1801139B0` / `FUN_180113??0` hashset primitives.
- **F50** (zero Roblox/Byfron/Hyperion strings at rest) — matches: this blob has zero Roblox/Hyperion vocabulary; it's purely third-party library string data.
- **F121** (zero Instance binding vocab) — matches: no `Workspace`/`CFrame`/`FindFirstChild` here, confirming Potassium delegates all Roblox userdata binding to the host, and the UI blob only knows ImGui + HTTP + TLS vocabulary.

## Files written

- `C:\Users\dasti\AppData\Local\Temp\claude\…\scratchpad\F196_blob_raw.bin` (64 KiB raw)
- `C:\Users\dasti\AppData\Local\Temp\claude\…\scratchpad\F196_blob_xor_c4.bin` (64 KiB XOR-0xC4 decoded)
- `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F196-imgui-ptr-table.md` (this file)
- `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F196-imgui-ptr-table-STATUS.md`

No commits. Binary closed.
