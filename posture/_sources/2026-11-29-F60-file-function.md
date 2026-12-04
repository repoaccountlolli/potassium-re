---
date: 2026-11-29
kind: re-note
scope: __FILE__ / __FUNCTION__ / assert leak hunt
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll (10,548,736 bytes)
status: done
fork: F60
---

# F60 — `__FILE__` / `__FUNCTION__` / assert leak hunt

## TL;DR

**Potassium's own source tree is completely scrubbed from the DLL.** All 28 path/URI/source-file leaks found at rest are XOR-0xC4 encoded and originate from **statically-linked third-party libraries** (CryptoPP, mbedTLS, libcurl, a font project). Zero `C:\Users\…`, zero PDB names, zero `Potassium` / `CorvusExec` / `Byfron` / `Luau` project strings, zero assert/Assert/ASSERT macro messages anywhere — plain text or XOR-C4. Assertions were stripped at build time (NDEBUG / `MBEDTLS_DEBUG_C` off).

## Method

```
plain scan  = regex over raw file bytes for printable runs ending in .cpp/.h/.c/.hpp/.cxx/.cc/.inl/.ipp/.py/.lua
xor-c4 scan = same, over (b ^ 0xC4 for b in file)
assert scan = "assert" / "Assert" / "ASSERT" with ±200-byte printable widening, plain and XOR-C4
extended    = drive-letter paths, https://, Users\|home/, project names, .pdb names
```

Rationale: `.rdata` is wholesale XOR-0xC4 obfuscated at rest (F07/F16); any source-file string lives XOR-C4 encoded. Plain-text + XOR-C4 covers both the obfuscated `.rdata` layer and any accidental leak elsewhere.

## Counts

| Category                         | Plain | XOR-C4 |
|----------------------------------|-------|--------|
| source-file ext (`.cpp` etc.)    |   0   |   28   |
| `assert` / `Assert` / `ASSERT`   |   0   |    0   |
| drive-letter path (`X:\…`)       |   0   |    0   via wide regex; **9 inside merged ext hits** |
| `https://…`                      |   0   |    4   |
| `Users\…` / `home/…`             |   0   |    0   |
| `Potassium`/`CorvusExec`/`Byfron`/`roblox` |   0   |    0   |
| `.pdb` names                     |   0   |    0   |
| `MBEDTLS_` symbol markers        |   0   |   30   |
| `mbedtls_` symbol markers        |   0   |   97   |
| `CURLE_` error codes             |   0   |    2   |
| Luau source names (lapi.cpp etc.) |   0   |    0   |
| `vcpkg` substring                |   0   |    9   |
| `cryptopp` substring             |   0   |    4   |
| `lean\library` substring         |   0   |    9   |

## 28 XOR-C4 ext hits — full byte cite

Format: `offset  raw-hex-bytes  decoded`

### CryptoPP (4)

```
0x003f8928  87fe98a7b6bdb4b0ab...  C:\cryptopp\sha_simd.cpp
0x003f8bf0  87fe98a7b6bdb4b0ab...  C:\cryptopp\rijndael_simd.cpp
0x003f8e87  f287fe98a7b6bdb4b0 ..  C:\cryptopp\gcm_simd.cpp (leading f2 = XOR-C4 of 0x36, tail-byte of preceding record)
0x003f9130  87fe98a7b6bdb4b0ab...  C:\cryptopp\gf2n_simd.cpp
```

### mbedTLS vcpkg port v3.6.2 (10 entries; 5 are `C:\vcpkg\…` paths split from 5 relative filenames — the 51+22/31-byte split is consistent with MSVC `__FILE__` literal pooling)

```
0x00422fc0  87fe98b2a7b4afa398...  C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.c
0x00422ff3  a8a1a5aa98a8ada6b6...  lean\library\ssl_tls.c
0x00424010  (dup)                   C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.c
0x00424043  a8a1a5aa98a8ada6b6...  lean\library\ssl_msg.c
0x00428e90  (dup)                   C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.c
0x00428ec3  a8a1a5aa98a8ada6b6...  lean\library\ssl_tls12_client.c
0x00429fe0  (dup)                   C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.c
0x0042a013  a8a1a5aa98a8ada6b6...  lean\library\ssl_tls12_server.c
0x0042b200  (dup)                   C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.c
0x0042b233  a8a1a5aa98a8ada6b6...  lean\library\ssl_tls13_client.c
0x0042bfd0  (dup)                   C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.c
0x0042c003  a8a1a5aa98a8ada6b6...  lean\library\ssl_tls13_server.c
0x0042cee0  (dup)                   C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.c
0x0042cf13  a8a1a5aa98a8ada6b6...  lean\library\ssl_client.c
0x0042d920  (dup)                   C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.c
0x0042d953  a8a1a5aa98a8ada6b6...  lean\library\ssl_tls13_generic.c
0x0042dfe0  (dup)                   C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.c
0x0042e013  a8a1a5aa98a8ada6b6...  lean\library\ssl_tls13_keys.c
```

The repeated `C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\` prefix matches `vcpkg` build-tree layout — `bd2f1f8c2f` is vcpkg's source-port hash for mbedTLS 3.6.2. Nine `.c` filenames match mbedTLS ≥3.6 SSL subtree. These are `__FILE__` expansions preserved from mbedTLS source for its own (now stripped at runtime) debug / error path.

### libcurl config templates (4)

```
0x003fd61c  e7e4acb0b0...  # https://curl.se/docs/http-cookies.html
0x003ff308  a2b0b484a1...  ftp@example.c   (libcurl default FTP password template leaf)
0x00400350  e7e49dab...   # Your alt-svc cache. https://curl.se/docs/alt-svc.html
0x004004f0  e7e49dab...   # Your HSTS cache. https://curl.se/docs/hsts.html
```

### Font-project leak (2)

```
0x00454dd2   2018 Sometype Mono Project Authors (https://github.c…
0x00455b18  periodcentered.c    (glyph name, not source file — matches Adobe Glyph List "periodcentered")
```

The "Sometype Mono" font is bundled as a Luau script / UI asset inside `.rdata`. Not code, not a leak of Potassium's tree.

## Asserts — zero hits

Even inside statically-linked mbedTLS (which normally emits plentiful `MBEDTLS_ASSERT_FAIL(` / `MBEDTLS_INTERNAL_VALIDATE_RET(` call-site messages), there are **zero** `assert`, `Assert`, `ASSERT` plain or XOR-C4 hits. mbedTLS was compiled with `MBEDTLS_PARAM_FAILED` stripped and `NDEBUG`. 30 `MBEDTLS_` + 97 `mbedtls_` identifiers remain (function-name strings bound into error-code→string helpers and runtime config checks), but no assert message bodies.

## Classification

Every single at-rest-visible path/URI leak comes from one of the four static dependencies already catalogued by F07 (XOR-C4 pattern scan):
- CryptoPP (SHA/AES/GCM/GF2n SIMD variants compiled on `C:\cryptopp\` — i.e. source checkout on a C:\ drive, not vcpkg port)
- mbedTLS 3.6.2 (vcpkg port `bd2f1f8c2f`, trees normalized to `.clean\library\`)
- libcurl (config file templates for cookie/alt-svc/HSTS caches)
- Sometype Mono font (UI asset)

**Nothing leaks of Potassium's own tree.** No `C:\Users\<name>\` developer path, no `Potassium.cpp`, no build host name, no PDB stub. The stripping is deliberate — `__FILE__` is the easiest fingerprint to forget, and Potassium forgot none.

## Phase C implications for CorvusExec clone

1. **Build-flag hygiene is mandatory.** Compile with `/D NDEBUG /D _NDEBUG`, link with `/MAP:nul /PDB:nul /PDBSTRIPPED` (or omit `/DEBUG`), strip `__FILE__`-bearing macros, and ensure no `#line "C:\path\…"` leaks via `__FILE__` preserved into logging paths.
2. **Static deps that leak are fine** as long as they're XOR-C4'd by the post-link pass. The `vcpkg bd2f1f8c2f` fingerprint for mbedTLS is not actionable for YARA (XOR-C4'd at rest = scan sees `0x87fe98b2a7b4afa398…` not readable strings).
3. **If we pick a different mbedTLS build**, the vcpkg hash changes but the overall shape (many `__FILE__` records from `lean\library\ssl_*.c`) stays. Our clone's version of this leak set should look similar — random would raise a differential suspicion.
4. **Match Potassium's assert strip across our deps**: `-DNDEBUG` + `-DMBEDTLS_PARAM_FAILED=do_nothing` or drop the `MBEDTLS_CHECK_PARAMS` macro-config.
5. **One tell to avoid**: the `C:\cryptopp\…` prefix (literal drive-letter root) differs from the `C:\vcpkg\buildtrees\…` vcpkg norm. If we ship CryptoPP via vcpkg both prefixes would be `C:\vcpkg\buildtrees\…` — more uniform than Potassium. Decide whether uniformity is a tell or a goal.

## Notes

- Scan-tool script left in scratchpad (`/tmp/f60_scan.py`, `/tmp/f60_more.py`, `/tmp/f60_final.py`) as one-shot pefile-less forensic — all three use open(path,'rb') + XOR-0xC4 bytewise + regex. No REA calls (REA inspect_* tools time out on this binary's string-dense regions; direct byte read is faster and already-cited).
- All offsets are file-raw offsets (not RVA). To convert to VA: raw `0x003f8928` lies in `.rdata` (per F01/F07 section map: `.rdata` raw = `0x395000`, VA = `0x1803EB000`; VA = `0x1803EB000 + (0x003f8928 - 0x395000)` = `0x180451928`).
- `C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\` is 51 bytes including the trailing `.c`-less terminator before the filename — matches MSVC's `__FILE__` macro expansion behaviour of inlining the full path through `_FILE_` + concat with filename at macro site.
