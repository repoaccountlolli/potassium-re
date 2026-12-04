# F59 — Potassium.dll vcpkg buildtree path leak inventory

**Binary**: `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll` (10,548,736 bytes)
**Scope**: `C:\vcpkg`, `c:\vcpkg`, `.clean\`, `buildtrees`, `vcpkg_installed`, `/src/v`, `\src\v` — plain + XOR-C4.
**Byte-cite rule**: every string extracted from a direct read this session.

## 1. Needles tested

| Label | Pattern (hex) |
|---|---|
| `C:\vcpkg plain` | `43 3a 5c 76 63 70 6b 67` |
| `C:\vcpkg XOR-C4` | `87 fe 98 b2 a7 b4 af a3` |
| `c:\vcpkg plain` | `63 3a 5c 76 63 70 6b 67` |
| `c:\vcpkg XOR-C4` | `a7 fe 98 b2 a7 b4 af a3` |
| `.clean\ plain` | `2e 63 6c 65 61 6e 5c` |
| `.clean\ XOR-C4` | `ea a7 a8 a1 a5 aa 98` |
| `buildtrees plain` | `62 75 69 6c 64 74 72 65 65 73` |
| `buildtrees XOR-C4` | `a6 b1 ad a8 a0 b0 b6 a1 a1 b7` |
| `vcpkg_installed plain` | `76 63 70 6b 67 5f 69 6e 73 74 61 6c 6c 65 64` |
| `vcpkg_installed XOR-C4` | `b2 a7 b4 af a3 9b ad aa b7 b0 a5 a8 a8 a1 a0` |
| `/src/v plain` | `2f 73 72 63 2f 76` |
| `/src/v XOR-C4` | `eb b7 b6 a7 eb b2` |
| `\src\v plain` | `5c 73 72 63 5c 76` |
| `\src\v XOR-C4` | `98 b7 b6 a7 98 b2` |

## 2. Summary

- Raw needle hits: **36**
- Unique offsets: **36**
- Unique decoded strings: **9**
- Plain encoding: **0**
- XOR-C4 encoding: **36**
- By section: `.rdata`=36

## 3. Unique paths (deduped by decoded string)

### `C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_client.c`

- Encoding: **XOR-C4**
- Length: 76 bytes
- Occurrences: 4
- First VA: `0x18042DAE0` (section `.rdata`, file off `0x42CEE0`)
- Other VAs: `0x18042DAE9`, `0x18042DAFB`, `0x18042DB11`
- Raw bytes @ `0x42CEE0`: `87 fe 98 b2 a7 b4 af a3 98 a6 b1 ad a8 a0 b0 b6 a1 a1 b7 98 a9 a6 a1 a0 b0 a8 b7 98 b7 b6 a7 98 b2 f7 ea f2 ea f6 e9 a6 a0 f6 a2 f5 a2 fc a7 f6`

### `C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_msg.c`

- Encoding: **XOR-C4**
- Length: 73 bytes
- Occurrences: 4
- First VA: `0x180424C10` (section `.rdata`, file off `0x424010`)
- Other VAs: `0x180424C19`, `0x180424C2B`, `0x180424C41`
- Raw bytes @ `0x424010`: `87 fe 98 b2 a7 b4 af a3 98 a6 b1 ad a8 a0 b0 b6 a1 a1 b7 98 a9 a6 a1 a0 b0 a8 b7 98 b7 b6 a7 98 b2 f7 ea f2 ea f6 e9 a6 a0 f6 a2 f5 a2 fc a7 f6`

### `C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_tls.c`

- Encoding: **XOR-C4**
- Length: 73 bytes
- Occurrences: 4
- First VA: `0x180423BC0` (section `.rdata`, file off `0x422FC0`)
- Other VAs: `0x180423BC9`, `0x180423BDB`, `0x180423BF1`
- Raw bytes @ `0x422FC0`: `87 fe 98 b2 a7 b4 af a3 98 a6 b1 ad a8 a0 b0 b6 a1 a1 b7 98 a9 a6 a1 a0 b0 a8 b7 98 b7 b6 a7 98 b2 f7 ea f2 ea f6 e9 a6 a0 f6 a2 f5 a2 fc a7 f6`

### `C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_tls12_client.c`

- Encoding: **XOR-C4**
- Length: 82 bytes
- Occurrences: 4
- First VA: `0x180429A90` (section `.rdata`, file off `0x428E90`)
- Other VAs: `0x180429A99`, `0x180429AAB`, `0x180429AC1`
- Raw bytes @ `0x428E90`: `87 fe 98 b2 a7 b4 af a3 98 a6 b1 ad a8 a0 b0 b6 a1 a1 b7 98 a9 a6 a1 a0 b0 a8 b7 98 b7 b6 a7 98 b2 f7 ea f2 ea f6 e9 a6 a0 f6 a2 f5 a2 fc a7 f6`

### `C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_tls12_server.c`

- Encoding: **XOR-C4**
- Length: 82 bytes
- Occurrences: 4
- First VA: `0x18042ABE0` (section `.rdata`, file off `0x429FE0`)
- Other VAs: `0x18042ABE9`, `0x18042ABFB`, `0x18042AC11`
- Raw bytes @ `0x429FE0`: `87 fe 98 b2 a7 b4 af a3 98 a6 b1 ad a8 a0 b0 b6 a1 a1 b7 98 a9 a6 a1 a0 b0 a8 b7 98 b7 b6 a7 98 b2 f7 ea f2 ea f6 e9 a6 a0 f6 a2 f5 a2 fc a7 f6`

### `C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_tls13_client.c`

- Encoding: **XOR-C4**
- Length: 82 bytes
- Occurrences: 4
- First VA: `0x18042BE00` (section `.rdata`, file off `0x42B200`)
- Other VAs: `0x18042BE09`, `0x18042BE1B`, `0x18042BE31`
- Raw bytes @ `0x42B200`: `87 fe 98 b2 a7 b4 af a3 98 a6 b1 ad a8 a0 b0 b6 a1 a1 b7 98 a9 a6 a1 a0 b0 a8 b7 98 b7 b6 a7 98 b2 f7 ea f2 ea f6 e9 a6 a0 f6 a2 f5 a2 fc a7 f6`

### `C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_tls13_generic.c`

- Encoding: **XOR-C4**
- Length: 83 bytes
- Occurrences: 4
- First VA: `0x18042E520` (section `.rdata`, file off `0x42D920`)
- Other VAs: `0x18042E529`, `0x18042E53B`, `0x18042E551`
- Raw bytes @ `0x42D920`: `87 fe 98 b2 a7 b4 af a3 98 a6 b1 ad a8 a0 b0 b6 a1 a1 b7 98 a9 a6 a1 a0 b0 a8 b7 98 b7 b6 a7 98 b2 f7 ea f2 ea f6 e9 a6 a0 f6 a2 f5 a2 fc a7 f6`

### `C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_tls13_keys.c`

- Encoding: **XOR-C4**
- Length: 80 bytes
- Occurrences: 4
- First VA: `0x18042EBE0` (section `.rdata`, file off `0x42DFE0`)
- Other VAs: `0x18042EBE9`, `0x18042EBFB`, `0x18042EC11`
- Raw bytes @ `0x42DFE0`: `87 fe 98 b2 a7 b4 af a3 98 a6 b1 ad a8 a0 b0 b6 a1 a1 b7 98 a9 a6 a1 a0 b0 a8 b7 98 b7 b6 a7 98 b2 f7 ea f2 ea f6 e9 a6 a0 f6 a2 f5 a2 fc a7 f6`

### `C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_tls13_server.c`

- Encoding: **XOR-C4**
- Length: 82 bytes
- Occurrences: 4
- First VA: `0x18042CBD0` (section `.rdata`, file off `0x42BFD0`)
- Other VAs: `0x18042CBD9`, `0x18042CBEB`, `0x18042CC01`
- Raw bytes @ `0x42BFD0`: `87 fe 98 b2 a7 b4 af a3 98 a6 b1 ad a8 a0 b0 b6 a1 a1 b7 98 a9 a6 a1 a0 b0 a8 b7 98 b7 b6 a7 98 b2 f7 ea f2 ea f6 e9 a6 a0 f6 a2 f5 a2 fc a7 f6`

## 4. Per-library buildtree map

| Library | Version-hash | Source files leaked |
|---|---|---|
| `mbedtls` | `3.6.2-bd2f1f8c2f.clean` | 9: `library\ssl_client.c`, `library\ssl_msg.c`, `library\ssl_tls.c`, `library\ssl_tls12_client.c`, `library\ssl_tls12_server.c` ... |

## 6. Non-vcpkg `.clean\` hits

(none — every `.clean\` hit is inside a vcpkg buildtree path)

## 7. Phase-C implication

- Potassium's build pipeline leaks `C:\vcpkg\buildtrees\<lib>\src\v<ver>-<hash>.clean\...` into XOR-C4-encoded strings in `.rdata`.
- Any static analyst who XOR-C4-decodes `.rdata` sees the exact dependency graph: library names, versions, commit hashes, even source filenames from mbedTLS assertion macros.
- For a CorvusExec Potassium-clone: either (a) accept the same leak (same dependency graph → same posture), or (b) strip assertion strings from statically-linked libs via linker `/RELEASE` + mbedTLS `MBEDTLS_ERROR_STRERROR_DUMMY`, which changes the posture.
- The leak is a *build-pipeline fingerprint*, not an active IOC — YARA rules against `vcpkg` or `.clean\` would also hit every vcpkg-built release binary on disk, so Hyperion is unlikely to key on it. Posture-match either way.
