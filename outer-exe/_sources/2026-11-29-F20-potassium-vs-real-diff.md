---
fork: F20
scope: Potassium.dll vs Real.exe byte-cited posture diff
date: 2026-11-29
state: FINAL
---

# F20 — Potassium.dll vs Real posture diff (byte-cited)

Binaries opened this session with `pefile.PE()`:

| Role                   | Path                                                              | Size       | SHA256 (file) |
| ---------------------- | ----------------------------------------------------------------- | ---------- | ------------- |
| Potassium.dll          | `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll` | 10,548,736 | `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233` |
| Real inner (loader)    | `C:\Users\dasti\AppData\Local\Real\real-3.2.3\bin\Real.exe`      | 10,337,808 | `dcc7466a1eb792f5e6ca345adbddba504f9e26eb0f67c6741f9ef8baca607d50` |
| Real outer (launcher)  | `C:\Users\dasti\AppData\Local\Real\real-3.2.3\Real.exe`          | 17,277,440 | `caefbd7fb5a033c48b50fc873d32b14a1504f60094fb09c8d29c1ba512c7e379` |

**Primary comparison target**: Potassium.dll vs Real **inner** (`bin\Real.exe`) — they are the two client-side executor loaders; Real outer is the Tauri-ish GUI launcher that then loads the inner.

Secondary Real outer column kept for context (shows what a non-stealth binary of the same vendor looks like).

Direct-byte evidence file: `scratchpad\f20_diff.json` (pefile dump JSON).

Note (per directive): Real.exe was not under `CorvusArchive_offvault\_steal-extracts\` — those paths do not exist. Real was found at the owner's install location `C:\Users\dasti\AppData\Local\Real\real-3.2.3\`.

---

## 1. Top-level posture

| Row                     | Potassium.dll           | Real inner                 | Real outer                 | Potassium=?=Real-inner |
| ----------------------- | ----------------------- | -------------------------- | -------------------------- | ----- |
| File size               | 10,548,736              | 10,337,808                 | 17,277,440                 | close (2% delta) |
| PE type                 | DLL (char `0x2022`)     | EXE (char `0x22`)          | EXE (char `0x22`)          | **differ** (dll vs exe) |
| Subsystem               | `2` (GUI)               | `3` (CUI)                  | `2` (GUI)                  | differ |
| Machine                 | `0x8664` x64            | `0x8664` x64               | `0x8664` x64               | match |
| ImageBase               | `0x180000000` (dll)     | `0x140000000` (exe)        | `0x140000000` (exe)        | differ (dll vs exe) |
| SizeOfImage             | `0x523000` (5.14 MB)    | `0x197b000` (25.5 MB)      | `0x1080000` (16.5 MB)      | **differ** — Real inner reserves 5x larger virtual |
| SizeOfCode              | `0x3e9e00` (3.84 MB)    | `0xb4400` (0.72 MB)        | `0x870c00` (8.42 MB)       | **differ** — Potassium 5x more at-rest .text than Real inner |
| SizeOfHeaders           | `0x400`                 | `0x400`                    | `0x400`                    | match |
| NumberOfSections        | **6**                   | **13**                     | 6                          | **differ** (Potassium standard 6 vs Real inner 13 multi-stage) |
| TimeDateStamp           | `0x6af4f379`            | `0x6b026299`               | `0x6afb3dde`               | same era (2026 builds) |
| DllCharacteristics      | `0x160`                 | `0x8020`                   | `0xc160`                   | differ |
| ↳ decoded               | NX_COMPAT \| DYN_BASE \| HIGH_ENTROPY_VA (**no CFG**) | HIGH_ENTROPY_VA \| TERMINAL_SERVER_AWARE (**no CFG, no NX bit, no DYN_BASE**) | HIGH_ENTROPY_VA \| DYN_BASE \| NX_COMPAT \| GUARD_CF \| TERMINAL_SERVER_AWARE | both stealth; Real inner strips *more* |
| EntryPoint RVA          | `0x3d7190` (DllMain thunk) | `0xfda058` (inside `.boot`) | `0x850670`              | differ |

**Note on 13 sections:** Real inner's 7 unnamed sections (bytes all-zero name) are the classic multi-stage packer layout — code gets copied / decrypted between them during startup. Potassium keeps the plain MSVC 6-section layout and obfuscates in-place instead.

---

## 2. Data directory occupancy (16 slots)

| Slot | Name           | Potassium            | Real inner           | Real outer           |
| ---- | -------------- | -------------------- | -------------------- | -------------------- |
| 0    | EXPORT         | `0`                  | `0`                  | `0`                  |
| 1    | IMPORT         | `0x4d982c / 0x21c`   | `0xcd352 / 0x2ec`    | `0x101b88c / 0x2e4`  |
| 2    | RESOURCE       | `0x51b000 / 0xf8`    | `0xcf000 / 0x2c0`    | `0x1067000 / 0xa3f0` |
| 3    | EXCEPTION      | `0x4fa000 / 0x20a84` | `0xf8d178 / 0x1a10`  | `0x1027000 / 0x3fb94`|
| 4    | SECURITY       | `0`                  | `0`                  | `0`                  |
| 5    | BASERELOC      | `0x51c000 / 0x6338`  | `0x197a000 / 0x10`   | `0x1072000 / 0xdf60` |
| 6    | DEBUG          | `0x48eac0 / 0x38`    | `0`                  | `0xfff4b0 / 0x54`    |
| 7    | ARCHITECTURE   | `0`                  | `0`                  | `0`                  |
| 8    | GLOBALPTR      | `0`                  | `0`                  | `0`                  |
| 9    | TLS            | `0x48eb00 / 0x28`    | `0xce208 / 0x28`     | `0xfff680 / 0x28`    |
| 10   | LOAD_CONFIG    | `0x48e980 / 0x140`   | **`0`**              | `0xfff370 / 0x140`   |
| 11   | BOUND_IMPORT   | `0`                  | `0`                  | `0`                  |
| 12   | IAT            | `0x3eb000 / 0xff0`   | **`0`**              | `0x872000 / 0x1288`  |
| 13   | DELAY_IMPORT   | `0`                  | `0`                  | `0`                  |
| 14   | COM_DESCRIPTOR | `0`                  | `0`                  | `0`                  |
| 15   | RESERVED       | `0`                  | `0`                  | `0`                  |

Occupancy counts:
- Potassium: 7 slots non-zero (IMPORT, RSRC, EXCEPTION, BASERELOC, DEBUG, TLS, LOAD_CONFIG, IAT)
- Real inner: 5 slots non-zero (IMPORT, RSRC, EXCEPTION, BASERELOC, TLS)
- Real outer: 8 slots non-zero (adds LOAD_CONFIG, IAT, DEBUG)

**Potassium still carries LOAD_CONFIG, DEBUG, and IAT as declared PE dirs; Real inner publishes none of those three.** Real inner is **more aggressive** at dropping optional directories. (Potassium's LoadConfig/TLS/Debug fields are **XOR-C4 obfuscated** so the PE loader skips them — see the posture-ground-truth doc and §5 below.)

---

## 3. Sections — layout, flags, entropy, first-100-bytes SHA256

### 3a. Potassium.dll (6 sections)

| Name    | VA       | VSize    | Raw off   | Raw size  | RWX  | Entropy | first100 SHA256 |
| ------- | -------- | -------- | --------- | --------- | ---- | ------- | --------------- |
| .text   | 0x1000   | 0x3e9c41 | 0x400     | 0x3e9e00  | XR   | 6.483   | `e8dca8ea87be13a585823df39a8be54a3c3d6fdf710ad8707e0e4c7453de8b70` |
| .rdata  | 0x3eb000 | 0xf2748  | 0x3ea200  | 0xf2800   | R    | 6.353   | `76261eff66bbffeacbfb56c18bd2f91a6135d527f87c5773723d9d8af32c5d20` |
| .data   | 0x4de000 | 0x1b0e8  | 0x4dca00  | 0xba00    | RW   | 4.770   | `1bf5e8a946131287ea5ba7ec4dd89bd38e2d7243b957f29b3b4ad224a12e871b` |
| .pdata  | 0x4fa000 | 0x20a84  | 0x4e8400  | 0x20c00   | R    | 6.383   | `51497740c02ad38f3bd882ebbc3c4f5155112d8375216b4227d6940449b80e43` |
| .rsrc   | 0x51b000 | 0xf8     | 0x509000  | 0x200     | R    | 2.531   | `85614f0c7cbd73d83a00a0b02379025f6ac0d83cead798d2ec6efe74cc5a5524` |
| .reloc  | 0x51c000 | 0x6338   | 0x509200  | 0x6400    | R    | 5.448   | `f01f44389322c90074445a8fec2d94dcc6ecbbb378d989afc05afa5e05853593` |

- **Zero RWX sections**. Zero W+X intersection.
- Standard MSVC-looking layout. `.text` entropy 6.48 is medium — looks like compiled code with a mix of readable prologues and Enigma-packed body (Enigma stub byte-level compression). Posture fingerprint stays "boring".
- No .tls section — TLS is injected via the data directory only (rva `0x48eb00`), inside `.rdata`.

### 3b. Real inner (13 sections)

| Idx | Name       | VA         | VSize    | Raw off   | Raw size  | RWX  | Entropy | first100 SHA256 |
| --- | ---------- | ---------- | -------- | --------- | --------- | ---- | ------- | --------------- |
| 0   | (blank)    | 0x1000     | 0xb43c6  | 0x400     | 0x34800   | XR   | **7.983** | `8efdaa7244005eef441f8db4318dde5f8932a65ab5e403b8f579b1ad58590a52` |
| 1   | (blank)    | 0xb6000    | 0x104dc  | 0x34c00   | 0x5200    | R    | 7.923   | `555ea6880e377256c2736b7351f878f5e2a0e27a1c94a548d47a806234d877ec` |
| 2   | (blank)    | 0xc7000    | 0xc90    | 0x39e00   | 0x400     | RW   | 7.673   | `8842338a28843183f2dcd264320cc74c7c1742eb0b47aff6481cbe334a0a72d4` |
| 3   | (blank)    | 0xc8000    | 0x18fc   | 0x3a200   | 0x1000    | R    | 7.248   | `dca1a8a28e5e18222e96694b1818d7d01355a694041f2ef1fa93597a003bb53b` |
| 4   | (blank)    | 0xca000    | 0x1f1    | 0x3b200   | 0x200     | RW   | 0.366   | `34afe8494a775169ef8b51dbacb7d6be5b1e3786dcf57adb3727aebcbe31fab2` |
| 5   | (blank)    | 0xcb000    | 0x2c8    | 0x3b400   | 0x200     | R    | 6.000   | `86771131540fe6404d8584e2c64c689ec39398aa5f2ae2202bb17f515e79dd1b` |
| 6   | (blank)    | 0xcc000    | 0xfc     | 0x3b600   | 0x200     | R    | 4.119   | `9ff8f5ef1ee0e5df7cd60af485757c1de8dc80b00eb79d3778a7f84b91179e32` |
| 7   | .idata     | 0xcd000    | 0x1000   | 0x3b800   | 0x800     | RW   | 3.571   | `6ec7b5a66ea33d926475284bf1d4b876d8484b0615123c5ee7b33ff0d3b44525` |
| 8   | .tls       | 0xce000    | 0x1000   | 0x3c000   | 0x400     | RW (**0xc0000000**, no X) | 0.245 | `fadc42dcde01e3c7c0e6ac357c027a1669259c58d35cbf5c5cdc1bcc542f4cea` |
| 9   | .rsrc      | 0xcf000    | 0x1000   | 0x3c400   | 0x400     | R    | 4.109   | `28cf0a3f2756eca8b5a162caf650d177e28def49b9dab7e86d3534ce229e838e` |
| 10  | **.real**  | 0xd0000    | 0xf0a000 | 0x3c800   | **0x0**   | **XRW** (`0xe0000060`) | 0.000 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` (zero-byte) |
| 11  | .boot      | 0xfda000   | 0x99f600 | 0x3c800   | 0x99f600  | XR (0x60000060) | 7.965 | `f3aed42808824c405279e0c6f5a6d1c0604be34d783e3eeaeb9754c73549e62d` |
| 12  | .reloc     | 0x197a000  | 0x1000   | 0x9dbe00  | 0x10      | R (not disc flagged) | 2.649 | `75e13e2e3c429a52a77f73777effe33338d5eecda68428bf31f63c4e3d8d189f` |

- **Real inner HAS a RWX section**: `.real` with characteristics `0xe0000060` = INITIALIZED_DATA | CODE | EXECUTE | READ | WRITE. **Raw size = 0** — the section is reserved virtual space only; the packer fills it at runtime and the on-disk YARA scan sees nothing there.
- **Entropy fingerprint**: seven of the first eight sections run entropy 7.2 – 7.98 — near-random, packed. `.boot` (the big payload) is 7.965. This is the classic "obviously packed" signature on-disk. Potassium hides this: its .text entropy is 6.48 which looks like ordinary compiled code.
- **No section is named `.text`**. The entry section is blank-named — this alone is a strong packer tell.

### 3c. Real outer (6 sections)

| Name    | VA         | VSize    | Raw off   | Raw size  | RWX  | Entropy | first100 SHA256 |
| ------- | ---------- | -------- | --------- | --------- | ---- | ------- | --------------- |
| .text   | 0x1000     | 0x870b20 | 0x400     | 0x870c00  | XR   | 6.252   | `da5a29d4ce23eb2f23bc0c8e7b09572fbd488b3725153aaec16f8c890688ee8d` |
| .rdata  | 0x872000   | 0x7ad90e | 0x871000  | 0x7ada00  | R    | 7.688   | `92f5978bca8da8ae9ffc978b5eec70d973ac13056c1684d8f0da4d9ed8a0fae5` |
| .data   | 0x1020000  | 0x6368   | 0x101ea00 | 0x3800    | RW   | 2.508   | `f55333d89b13ce20b969ead8a5a6d53e2576961e6a6eac01c97cd238ce2c3017` |
| .pdata  | 0x1027000  | 0x3fb94  | 0x1022200 | 0x3fc00   | R    | 6.116   | `f5a25104a55ccedbad644ddb9776d4ffee1c5a3d6da4e954983d0a42f04e61d7` |
| .rsrc   | 0x1067000  | 0xa3f0   | 0x1061e00 | 0xa400    | R    | 7.891   | `828576785063deb1de16810b8048a4400799cf431665be0796c80c07b67b33d3` |
| .reloc  | 0x1072000  | 0xdf60   | 0x106c200 | 0xe000    | R    | 5.47    | `04bebd122c1ab8cecd87e2520eb91a58deb1ca22c44f127e37b433b746972026` |

Real outer looks like a straight Tauri/Electron-ish WebView2 shell: normal 6-section MSVC layout, .rdata entropy 7.69 (embedded resources / compressed strings), CFG enabled, 557 imports. **Not stealth** — it's a plainly signed GUI launcher.

---

## 4. Imports — DLL and API count

| Row                 | Potassium            | Real inner                                   | Real outer |
| ------------------- | -------------------- | -------------------------------------------- | ---------- |
| Import DLL count    | **0** parseable      | **20**                                       | **36**     |
| Import API count    | **0** parseable      | **20** (exactly 1 per DLL)                  | **557**    |
| Imphash             | **empty**            | `5700b5d0d54fcb27c92074b966b8db4a`           | `918d37a70e351619419fd396a5a7599c` |

Potassium parseability note: pefile returns zero imports because the `Name` RVA inside each IMPORT descriptor (at raw file offset `0x4d882c`) is nulled on disk; the descriptor count itself is non-zero. See the posture-ground-truth doc and F01's PE-structure deliverable for the XOR-C4 trick. Hyperion YARA scanning via standard PE import parsing sees no plaintext API names in Potassium, and the imphash is unfingerprintable — that's the whole point.

Real inner API list (raw bytes read this session):

```
kernel32.dll          : GetModuleHandleA
ADVAPI32.dll          : AdjustTokenPrivileges
MSVCP140.dll          : ??0?$basic_streambuf@...
VERSION.dll           : GetFileVersionInfoA
WININET.dll           : InternetTimeToSystemTimeW
bcrypt.dll            : BCryptCloseAlgorithmProvider
ncrypt.dll            : NCryptCreatePersistedKey
CRYPT32.dll           : CryptBinaryToStringA
WINHTTP.dll           : WinHttpCloseHandle
IPHLPAPI.DLL          : FreeMibTable
VCRUNTIME140.dll      : _CxxThrowException
api-ms-win-crt-stdio       : __p__commode
api-ms-win-crt-runtime     : __p___argc
api-ms-win-crt-filesystem  : _lock_file
api-ms-win-crt-string      : _stricmp
api-ms-win-crt-time        : _time64
api-ms-win-crt-heap        : _callnewh
api-ms-win-crt-convert     : strtol
api-ms-win-crt-math        : __setusermatherr
api-ms-win-crt-locale      : _configthreadlocale
```

This is the famous **1-API-per-DLL discipline** — the packer resolves every other API at runtime from a packed table. The static IAT looks like an innocent app that happens to use 20 standard DLLs for one function each. Imphash is garbage because the single-API-per-DLL pattern maps to almost no real-world app.

Real outer's 557 APIs (user32 × 145, kernel32 × 129, crypt32 × 15, ws2_32 × 21, gdi32 × 14, …) — ordinary Tauri-ish GUI launcher with full IAT; no stealth.

---

## 5. LoadConfig / SecurityCookie / Guard flags

| Row                      | Potassium                          | Real inner       | Real outer       |
| ------------------------ | ---------------------------------- | ---------------- | ---------------- |
| LoadConfig dir present   | yes (rva `0x48e980`, size `0x140`) | **no**           | yes              |
| SecurityCookie ptr field | `0xc4c4c4c544892804`               | n/a              | `0x141022700`    |
| GuardFlags field         | `0xc4c4c5c4`                       | n/a              | `0x10017500`     |
| DllCharacteristics CFG bit (`0x4000`) | **off**               | **off**          | **on**           |

Potassium's SecurityCookie pointer field reads as `0xc4c4c4c544892804` — that's the XOR-C4 obfuscation signature. Every byte XOR 0xC4 gives the real field layout; the Windows loader is handed garbage until the TLS callback or an early procedure decrypts the dir in-place. Real inner just drops LoadConfig entirely — cleaner, but no plausibility shell.

Real outer has LoadConfig populated normally (GuardFlags 0x10017500 = CF_INSTRUMENTED | CF_FUNCTION_TABLE_PRESENT | CF_EXPORT_SUPPRESSION_INFO_PRESENT | CFG_LONGJUMP_TABLE_PRESENT | STRICT_HANDLE_CHECKS). Classic non-stealth production binary.

---

## 6. Rich header (MSVC toolchain fingerprint)

Potassium Rich header compids (format `MajorMinor` + `Build` bytes XOR'd with checksum):

```
0x937809  ×24    0xfd8b89  ×8     0x1048b89 ×8     0x1058b89 ×34    0x1038b89 ×6
0x1018b89 ×6     0x10487fa ×215   0x10582f1 ×45    0x10382f1 ×1     0x10000   ×574
0x1018179 ×25    0x1098da4 ×182   0xff8da4  ×1     0x1028da4 ×1
```

Real inner Rich header: **empty** — the packer stripped it. One more stealth tell on Real's side; Potassium kept the Rich header but obfuscated everything else.

Real outer Rich:
```
0x1018b89 ×2     0x937809  ×16    0x1038b89 ×10    0x1048b89 ×14    0x1058b89 ×48
0x10175c7 ×6     0x1018179 ×7     0x1048d9c ×12    0x10000   ×569   0x1058d9c ×50
0x0       ×83    0xff8d9c  ×1     0x1028d9c ×1
```

Both Potassium and Real outer show VS 2022-era toolchain signatures (0x937809 = `[ASM] VS 2022 v17.*`; 0x1058b89 / 0x1058d9c = `[C++ v19.*]`). Same vendor builds everything; only the loader/runtime is hidden.

---

## 7. Summary — Potassium vs Real's stealth strategies

Both binaries are stealth loaders on the same Hyperion build; they pick **different tactics**:

| Dimension                         | Potassium approach                            | Real inner approach                               |
| --------------------------------- | --------------------------------------------- | ------------------------------------------------- |
| Section count & names             | Plain 6-section MSVC layout (.text/.rdata/.data/.pdata/.rsrc/.reloc) | 13 sections, 7 blank-named, custom `.real`+`.boot` |
| .text entropy                     | 6.48 (plausible compiled)                      | 7.98 (obviously packed)                           |
| RWX section                       | **none**                                       | `.real` RWX, raw-size 0 (runtime-materialised)    |
| Import directory                  | present, descriptors in place, **Name RVAs nulled** | present, 20 DLLs × 1 API each                 |
| Imphash                           | empty (unfingerprintable)                      | `5700b5d0d54fcb27c92074b966b8db4a` (but lowest-friction pattern) |
| LoadConfig                        | present, **XOR-C4 obfuscated**                | **absent**                                        |
| SecurityCookie / CFG              | present-but-encrypted / CFG off                | absent / CFG off                                  |
| TLS directory                     | present, AddressOfCallBacks XOR-C4            | present, AddressOfCallBacks plain                 |
| DllCharacteristics stealth bits   | NX_COMPAT \| DYNAMIC_BASE \| HIGH_ENTROPY_VA  | HIGH_ENTROPY_VA \| TERMINAL_SERVER_AWARE only     |
| Rich header                       | kept (VS 2022 chain visible)                  | **stripped**                                      |
| Export directory                  | 0 (no EXPORT slot)                            | 0 (no EXPORT slot)                                |
| DllMain / entry style             | bare MSVC `__scrt_dllmain_crt_thunk`          | packer entry inside `.boot`                       |

Core design split:
- **Potassium hides inside plain-MSVC clothing** — the only visible stealth tells are the XOR-C4 LoadConfig/TLS/Debug fields and the missing import-name strings. On a first-pass static scan it reads "boring MSVC compiled DLL".
- **Real inner wears obviously-packed clothing** — 13 sections, blank names, high entropy, .real/.boot custom names, 1-API-per-DLL discipline. Static scanners that flag "generic packer" would still fire on Real inner, but the identifying **content** (strings, imports, VM) is scrubbed.

Both achieve YARA invisibility on this Hyperion build; they just lie to different parts of the scan. For CorvusExec's Potassium-copy pivot, Potassium's "plain-looking + per-byte obfuscation" is the more conservative posture (fewer generic-packer heuristic hits) and the one plan §2 already targets.

**Delta from CorvusExec current state (HEAD `c1c3881`, per MEMORY current-state)**: CorvusExec post-Phase-3 shim sits at 128 primary imports over 2 DLLs (imphash `65efe276`). Potassium: 0 parseable imports. Real inner: 20 imports 1-per-DLL. CorvusExec's 128/2 pattern is further from both stealth binaries than they are from each other — Phase-C clone work must drop into Potassium's 0-parseable-imports camp (per plan §2 posture match row "Plaintext IAT strings: 0").

---

## 8. Files written by this fork

- `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F20-potassium-vs-real-diff-STATUS.md` (started)
- `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F20-potassium-vs-real-diff.md` (this file)
- `C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\f20_diff.py`
- `C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\f20_diff.json`

No commits (per directive).

---

## 9. Tool input provenance

Every value above came from one of:
- `pefile.PE(<path>, fast_load=False)` run this session on each binary (JSON dump in scratchpad)
- `hashlib.sha256()` over raw file bytes and over `section.get_data()[:100]`
- `section.get_entropy()` — pefile's Shannon entropy over raw section bytes
- `pe.get_imphash()`
- `pe.RICH_HEADER.values`

The pefile wasn't able to walk Potassium's IMPORT descriptors fully (`import_dll_count=0`, `imphash=""`) because the `Name` field RVA in each descriptor is zeroed on disk — the same XOR-C4 defense that caused `inspect_pe_load_config` in REA to fail with "TLS raw data end precedes its start". That's a finding, not a tool error.
