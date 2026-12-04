---
fork: F212 + 2026-11-30 amendment folded (F268, F274, F292)
date: 2026-11-30
kind: master-synthesis
scope: consolidate ~190 FINAL Potassium.dll RE deliverables into one byte-cited index
binary: Potassium.dll — `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll` (Build A, SHA e3a3338…, 10,548,736 B)
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
size: 10,548,736 bytes
imagebase: 0x180000000
dmca: 17 USC §1201(f) interop on owner-licensed binary
method: synthesis-only, no binary open this fork — reads peer FINAL docs
---

# Potassium.dll master index

> ⚠️ **2026-12-01 ROUND-2 closure landed ANOTHER round of corrections.** Read
> [`2026-12-01-round2-closure-synthesis.md`](2026-12-01-round2-closure-synthesis.md)
> and [`2026-12-01-gap-list-v3.md`](2026-12-01-gap-list-v3.md) first.
> Round-2 OVERRULES on top of round-1:
>
> - RobloxEncoder perm = multiplicative (`op * 0xE3 mod 256`), vftable @ `0x18048E078`, slot 1 @ `0x1802C9AC0`
> - RTTI = STANDARD MSVC x64 (round-1 "non-standard" was bad anchor). TD = name_start-0x10 (463/463). **Slot 2** = `_Do_call` (not slot 1). 6 slots, 3 roles (copy-ctor/move-ctor/Do_call).
> - Caesar = **mod-26 letters + mod-10 digits** (not byte-5). `messagebo^` → `messagebox`, `=ebSocket` → `WebSocket`.
> - Potassium.dll does NOT self-unlink from LDR. 46 `gs:[0x60]` sites all READ-ONLY resolver walks.
> - Luau cb-install NOT in Potassium.dll (99 `[reg+0x6?8]` stores classified — all libcurl/strings).
> - Whole `.rdata` is XOR-C4 covered (not just COL records).
> - Outer EXE has ZERO 0xC4 runs in entire file. Inner DLL NOT embedded in XOR-C4 form.
> - Frontend = raw Brotli, Vue 3.5.35 + Vite + Monaco, 16 assets.
> - MCP = streamable-HTTP (not WS). `POST and OPTIONS`, `Mcp-Session-Id`, `text/event-stream`.
> - Head blob @ 0x180470000 decoder NOT in Potassium.dll. 11 standard codecs REFUTED.
> - RobloxPlayerBeta.dll has NO `.text` section — only `.byfron` (15.6 MB entropy 6.78). Only export `run` @ RVA `0x7F5CE0`.
>
> ⚠️ **Prior 2026-11-30 round-1 corrections** (still valid):
>
> - F141/F142 "Luau triangle" cb-install → ALL-LIBCURL (SMTP/SMB)
> - F202 nlohmann rule → version-specific (v3.12.0 plain / v8.67.5 encoded)
> - F122/F196 blob @ 0x180470000 → NOT stb_compress font / NOT ixws vocab
> - Potassium.dll IMPHASH / "128 imports" → DLL has NO readable import table
>
> See the v3 gap-list for full post-round-2 status.

Every claim below carries an `Fxx §y` back-reference to the originating fork
note. If you need the bytes, open that fork and read its byte-cite section.
This doc is the single-stop map; it does not re-cite raw bytes.

**History:** F212 shipped 20 sections on 2026-11-29. Three forks landed
afterwards (F268, F274, F292) — their patches are folded inline. Original
amendment doc archived as `archive/2026-11-30-master-index-amendment.md`.

## 0. Headline posture

- PE32+ Windows DLL, Machine=0x8664, 6 sections, link time 2026-11-11
  23:00:09 UTC, MSVC link.exe 14.51 (VS2022 17.14+). (F178 §1, F120, F61)
- **Zero exports** confirmed byte-level. Zero manifest identity (empty
  `<assembly>` RT_MANIFEST, 0x91 bytes). (F200, F201)
- Debug directory XOR-0xC4 encoded at rest; decoded = POGO + ILTCG only, no
  CV/PDB. (F178 §3, F79)
- `.rdata` carries three stacked obfuscation layers: XOR-0xC4 on data
  structures, Caesar+5 on RTTI letters/digits, FNV-1a 32-bit on API names.
  (F07, F189, F152 §2)
- `.text` plaintext x64 MSVC-emitted code, entropy 5.29-6.55, 86.5%
  instruction bytes, NOT Enigma-packed. (F02, F09 — F257 seals)
- DllCharacteristics 0x0160 — no `GUARD_CF`, no FORCE_INTEGRITY. /GS cookie
  kept (default `0x00002B992DDFA232` at `0x1804DECC0`). (F28, F52, F62, F179 §1)
- Manual-mapped by external loader (= outer Tauri `Potassium.exe`); Windows
  loader can NEVER parse this image because IAT/IMPORT directories are
  XOR-C4'd. (F204, F11, F292)
- t+45s death downstream of VAD lane — iter420 passes
  `NtQueryVirtualMemory(class=2)` with a plain `shell32.dll` name; kill is
  content-hash or YARA, NOT bad_cert. (standing order #22,
  `feedback_byte_cite_scanner_api_before_probe_2026_11_26`)

## 1. PE posture & layout

### 1.1 Section table (F01, F08, F66, F67, F93)

| Section | VSize | RSize | Characteristics | Role |
|---|---|---|---|---|
| `.text` | 4,103,680 | 4,103,680 | CODE+EXEC+READ | x64 instruction stream, plaintext |
| `.rdata` | 1,437,696 | 1,437,696 | INIT+READ | XOR-C4 data, Caesar+5 RTTI, FNV targets |
| `.data` | 94,208 | 36,864 | INIT+READ+WRITE | 12 live runs (cookie seed + 39,040 B type_info) |
| `.pdata` | 133,632 | 133,632 | INIT+READ | 11,147 RUNTIME_FUNCTION, UNWIND_INFO XOR-C4'd |
| `.rsrc` | 4,096 | 4,096 | INIT+READ | single 0x91-byte empty RT_MANIFEST (F201) |
| `.reloc` | 102,400 | 102,400 | INIT+READ+DISCARDABLE | 83 blocks / 12,368 entries (F04) |

Zero RWX sections, zero section-char deviations from MSVC canon. (F66, F67,
F93)

### 1.2 Data Directories (F05, F200, F201, F178 §4)

Empty: EXPORT, CERT (SECURITY), ARCH, GLOBAL_PTR, BOUND_IMPORT,
DELAY_IMPORT, COM, Reserved. Populated with XOR-C4 payload: IMPORT, IAT,
DEBUG, EXCEPTION (.pdata), LOAD_CONFIG, TLS, RESOURCE (.rsrc), BASERELOC
(.reloc).

### 1.3 Rich stamp (F120, F178 §2)

Rich block `[0x80 .. 0x108)`, 14 comp_id/count pairs, XOR mask
`0x272F3078`. Computed stamp == stored mask → **genuine, untampered**. 14
entries span MSVC 14.44 utc1/C/C++/cvtres/masm + VS2013-era C lib imports.
Default link.exe, no `/emittoolversioninfo:no`, no post-link strip.

### 1.4 Checksum, alignment, overlay (F91, F93, F08, F66)

- `CheckSum = 0`, computed `0x00A19C55` — MSVC default (no `/RELEASE`
  switch), benign; not anti-tamper. (F91)
- SectionAlignment `0x1000`, FileAlignment `0x200` — standard; zero
  deviations. (F93)
- 5 MB **pure-zero overlay** past raw 0x510000 = 50% of file. No zero-4KB
  packed blocks anywhere in payload halves. (F08, F66)

## 2. Obfuscation layers

### 2.1 XOR-0xC4 single-byte on `.rdata` (F07, F64, F122, F123, F160, F189, F274)

- Catalogued 3,886 runs of `0xC4` ≥ 8 bytes in `.rdata` only. (F07)
- 14,681 total XOR-C4'd strings; 31 imported DLL names recoverable. (F64)
- CRT XCU init array: 3,701 ctor slots XOR-C4'd, 3,691 live. External loader
  decrypts BEFORE DllMain executes. (F123)
- 64 KB blob @ `0x180470000` — **CORRECTED 2026-11-30** (see
  `2026-11-30-gap-closure-sweep.md` §1). Two parts: (a) 57 KB head with
  UNKNOWN encoding (not AES/ChaCha/gzip/zlib/zstd/stb/TTF/periodic-XOR;
  entropy 7.43, chi-square 63930); (b) 6 KB tail @ `0x18047e79c` is an
  XOR-C4 string table with ProggyClean.ttf, sfnt tags
  (cmap/loca/head/glyf/hhea/hmtx/kern/GPOS), GetDpiForMonitor, key names
  (Mouse 1 / Num 0 / Caps Lock / ...), ImGui color-picker strings,
  "Abnormal closure". 757 LEA refs point only into tail, zero into head.
  Pointer table is 108 entries, not 271. Prior "stb_compress font" and
  "ixws vocab tail" claims from F122/F196 are REFUTED by Gap 10.
  (gap10, orig F122/F196)
- **Each vftable on disk is entirely XOR-0xC4** (F274 §2.3, §11):
  `vftable[-8]` COL back-pointer, `vftable[0]` destructor,
  `vftable[1..N]` all virtual methods. All decode to `.text` VAs after XOR.
- **COL itself (24 bytes)** XOR-C4'd. Decoded fields: signature=1 (64-bit),
  pTypeDescriptor_RVA, pClassHierarchyDescriptor_RVA, pSelf_RVA — all
  resolve cleanly for 10 walked classes.
- **TD vftable ptr `0x180435B78` stays plain**; TD name field is Caesar+5
  (orthogonal layer).
- `.text` plaintext — no XOR applied there. (F07)
- **Phase C action:** loader must patch vftables+COLs in-place at DllMain or
  TLS CB before any virtual dispatch. YARA rule keyed on COL fingerprint
  (`01 00 00 00 00 00 00 00 ... <TD_RVA>`) misses Potassium and must miss
  CorvusExec.

### 2.2 Caesar +5 letters/digits on RTTI (F189, F202, F160)

- Per-letter +5 mod 26, per-digit +5 mod 10. Non-letter/non-digit bytes
  verbatim. (F189 §2)
- `.?AV` / `.?AU` / `.?AW` prefixes stay plain. Only body ciphered. (F189 §2)
- Selectively applied **per-library at build time**: CryptoPP, Luau,
  DrawingAPI, ixws classes all Caesar'd; `nlohmann::json_abi_v3_12_0`
  **escaped the pass**, stored plain. (F202 §2)
- Spot-checks verified: `HwduytUU → CryptoPP`, `Qzfz → Luau`, `nc → ix`,
  `xyi → std`. (F189 §2)
- 463 total TypeDescriptors; shared vtable at `0x180435B78`. (F160, F191)
- **Caesar+5 and XOR-C4 are orthogonal** — Caesar on TD name field only,
  XOR-C4 on COL + full vftable + all `.rdata` metadata directories. Phase C
  must apply BOTH at post-link time.

### 2.3 FNV-1a 32-bit API hashing (F152, F163, F23)

- Seed `0x811C9DC5`, prime `0x01000193`, per-call-site custom seed via
  Fibonacci mix `0x9E3779B97F4A7C15`. (F152 §2)
- 35 `gs:[0x60]` PEB walks across 13 top-level procs in VA range
  `0x180219890..0x1802c760a`. (F152 §1)
- No IAT thunk for these APIs — each call-site re-walks
  `PEB.Ldr.InLoadOrderModuleList` and hashes the export name table. (F152 §1)
- 12 FNV-1a resolutions enumerated at PEB hashes 13-24
  (`FillConsoleOutputAttribute` → `SetClipboardData`). (F163)
- Heaviest resolver = `FUN_18027e8d0` with 7 chained kernel32 calls. (F152 §1)

## 3. DllMain & bootstrap

### 3.1 Entry point (posture-ground-truth, F204)

- DllMain @ VA `0x1803D7190` (posture-ground-truth §3).
- **F204 FALSIFIED** the "DllMain is self-resolver" hypothesis. All IAT,
  IMPORT, LOAD_CONFIG directories XOR-C4'd at rest — Windows loader
  cannot parse this image. External loader must decrypt before DllMain
  executes. (F204)

### 3.2 Manual-mapping evidence (F174, F204, F123, F292)

- Only **3 shipped binaries**: outer Tauri `Potassium.exe` (28.5 MB),
  `bin\Potassium.dll` (10.5 MB runtime), `bin\Decompiler.exe` (2.79 MB
  luau-lifter). No separate injector.exe/mapper.exe. (F292)
- Outer Tauri EXE **IS the sole injector** — Rust `src\injector.rs`
  source-path leak at `0x0157975x..` confirms. (F292)
- Image **cannot be LoadLibrary'd** as-is (IMPORT XOR-C4 kills the
  loader). (F204)
- CRT XCU ctor table XOR-C4'd pre-DllMain → external agent decrypts the 3,691
  live ctors first, then calls `DllMain`. (F123)
- Loader step pseudo-sequence:
  1. Outer Tauri EXE enumerates processes → `RobloxPlayerBeta.exe`
     (plain ASCII @ outer `0x015797A4`).
  2. Dynamic-resolve write primitives via `GetProcAddress` +
     `LoadLibraryW` (zero static IAT entries for WriteProcessMemory /
     VirtualAllocEx / CreateRemoteThread / Nt* process-write).
  3. Map `Potassium.dll` at 0x180000000.
  4. Decrypt IAT + IMPORT + LOAD_CONFIG + TLS + Debug (XOR 0xC4).
  5. Decrypt vftables + COLs in `.rdata` (XOR 0xC4).
  6. Resolve imports (plain Windows loader mechanism post-decrypt).
  7. Decrypt XCU ctor list.
  8. Call `_CRT_INIT` + DllMain@0x1803D7190.

### 3.3 P → gS single-instruction chain (F10)

- Single-instruction resolver `mov rdi, [rcx+0x18]` at installer prologue
  resolves process → Luau global_State pointer. (F10)

## 4. Luau integration

### 4.1 cb-install triangle (F140, F141, F142, F282, F143)

**Correction to earlier Plan §1 VAs** — actual Luau cb-install trio:

| Slot | Offset | VA | Containing proc |
|---|---|---|---|
| cb.userthread | `gS+0x6B8` | `0x18034BD04` | `FUN_18034BB50` |
| cb.interrupt=NULL | `gS+0x6A8` | `0x18034BD0B` | `FUN_18034BB50` |
| — | — | `0x18034C2DF` | orphan cold block |
| cb.interrupt=NULL | `gS+0x6A8` | `0x18034C2E6` | orphan |
| cb.userthread | `gS+0x6B8` | `0x18034C8D5` | `FUN_18034C850` |
| cb.interrupt=NULL | `gS+0x6A8` | `0x18034C8DC` | `FUN_18034C850` |

- `+0x6F8` enumeration: 8 hits total, **ALL non-Luau** (MSVC stack-init with
  imm64 constants, or libcurl `Curl_easy->conn+0x6F8` SMTP SASL). (F140, F153)
- `+0x6B8` enumeration: 15 hits total, **3 genuine Luau userthread
  installs** (byte-cited via adjacent `+0x6A8=0` interrupt-NULL). (F141)
- `+0x6A8=0` enumeration: exactly 3 hits, all confirm Luau "install
  triangle". (F142)
- Plan §1's earlier preresume VA `0x1803423D0` is **libcurl SMTP
  state-machine** FUN_180343AE0 = `smtp_statemach_act`. (F31, F153)

### 4.2 Luau ABI reconciliation (F282)

- `CORVUS_CB_PRERESUME_OFF = 0x6F8` in runtime.cpp:124 **correct** for
  target build `2c6fd5e09aaf4cfa-0.748`. (F282 §Verdict)
- `include/Struct.hpp` documents UPSTREAM Luau 0.670 layout with
  `cb @ gS+0x638` — F253 wrong to cite it as ground truth. (F282 §1)
- Actual Roblox 0.747+ layout: `cb @ gS+0x6A0`, Δ+0x68 base shift from
  upstream. (F282 §Verdict)
- cb.interrupt `+0x6A8` (was 0x688), userthread `+0x6B8`, preresume
  `+0x6F8` (was 0x690). (F282 §2)

### 4.3 Bytecode compiler (F205-luau, F15)

- `BytecodeBuilder` @ `0x180481A40` (F205-luau).
- 13 `Compile`/`Compiler` visitor passes with 66-slot vtables. (F205-luau)
- `BytecodeEncoder` RTTI entry 273 — Potassium-own `RobloxEncoder`
  (entry 272) derives from Luau base. (F202 §4)
- No full VM embedded. Host L capture only — rides host's VM via the
  cb-install triangle on gS+0x6B8/6A8. (F15)
- FNV hashes present for Windows APIs, not Luau symbols. (F15)

### 4.4 UNC vocabulary surface (F14, F275)

- Only 5/85 canonical sUNC names as plain strings: `WebSocket`, `md5`,
  `request`, `require`, `sha256`. (F14)
- 12 Potassium-own lambdas Caesar+5'd in `.data` — canonical sUNC ~100
  names ABSENT at rest. (F275)
- 7 standalone Luau global name strings at `0x18047F520-0x18047F5B8`. (F36)

### 4.5 TValue / metatable primitives (F37, F38, F39)

- 21 `[rdi+0xC]` tt writes across 9 procs matching Luau type tags 0-7. (F37)
- F34 — 54 lua_CFunction candidates by prologue+epilogue shape.
- Metatable/error handling: **zero at-rest evidence** — fully delegated to
  host VM via cb hooks. (F38, F39)
- F31/F32/F33: **ZERO** hash hits for `lua_pcall` / `lua_resume` /
  `lua_pushcclosure` symbol names. All host-side.

### 4.6 Luau fork AST class catalog (F274 §1, §5, §8)

| Class | TD VA | vftable VA | ctor-site VA | role |
|---|---|---|---|---|
| AstExprConstantInteger | 0x1804E2308 | 0x180480750 | 0x180152ACC | int64 literal |
| AstExprInstantiate | 0x1804E2398 | 0x180480570 | 0x1801520AF | generic instantiate |
| AstTypeOptional | 0x1804E2538 | 0x180480780 | 0x1801467D9 | `T?` type expr |
| AstStatDeclareExternType | 0x1804E2500 | 0x1804806F0 | 0x18013E716 | post-rename form |
| AstStatClass | 0x1804E2BD8 | 0x180480A20 | 0x18013B3C0 | pre-rename form |

- Both AstStatClass + AstStatDeclareExternType present → binary built in
  Oct-2025 Luau-rename transition window.
- Each class has **exactly 1 ctor xref** in 4MB `.text` → parser is a single
  ~96KB function in `0x18013B000..0x180153000`.
- 5-slot AstNode-descendant vftable shape:
  `{dtor_unique, 0x1800C27F0 visit, 0x1801186D0 default_noop ×3}`.
- Luau total: **71 RTTI records**, ≥60 upstream + 5 fork.
- **Phase C shortcut:** CorvusExec can bundle **plain upstream Luau 0.670**,
  not the Roblox fork. We consume already-compiled bytecode; parser-side
  fork classes are not needed.

## 5. UNC coverage summary (F14, F275, F275 §whitelist)

- At-rest string surface: 5 of ~85 sUNC names.
- 12 Potassium-own lambdas enumerated — Caesar+5 encoded in `.data`.
- Full UNC namespace resolved at runtime via host L capture; Potassium's
  `.data` carries only its proprietary lambda dispatcher table.
- Zero Roblox userdata strings (`Workspace`, `Players`, etc.) at rest. (F121)

## 6. CryptoPP (F81, F108, F155, F198, F189, F202)

- 269 TypeDescriptors total. (F155, F202 §3)
- 70 of 74 entries in the RTTI slice 200-273 are CryptoPP (94.6%). (F202 §3)
- Full crypto surface:
  - **Hashes**: SHA1 / SHA224 / SHA256 / SHA384 / SHA512 / SHA3-224/256/384/512,
    MD5 (as `Weak1`), xxHash64 (via zstd). (F202 §3, F29)
  - **Ciphers**: Rijndael Enc+Dec (AES all key sizes), CBC/CFB/ECB/OFB mode
    policies + `ModeBase`, AES-NI 64-instruction two-stack
    implementation. (F155, F81)
  - **MAC**: `HMAC_Base`, `MessageAuthenticationCode`, HMAC-SHA family.
  - **PK**: `RSAFunction`, `X509PublicKey`, `ASN1Object`, `OAEP_Base`,
    `P1363_MGF1`, `TrapdoorFunction`, RSA-OAEP<SHA256>+MGF1. (F202 §3)
  - **ECC**: point-infra only, no higher-level KeyAgreement surface. (F155)
  - **Filters**: `StreamTransformationFilter`, `HexEncoder/Decoder`,
    `BaseN_Encoder/Decoder`, `StringSource`, `SimpleProxyFilter`,
    `FilterWithBufferedInput`, `FilterPutSpaceHelper`, `Grouper`,
    `Source`, `Empty`. (F202 §3)
  - **Exceptions**: 14 CryptoPP exception TDs confirmed via F198 —
    `Exception` (base), `InvalidArgument`, `NotImplemented`,
    `InvalidKeyLength`, `InvalidCiphertext`, `BERDecodeErr`,
    `HashVerificationFailed`, `SelfTestFailure`, `InvalidDataFormat`,
    `InvalidMaterial`, `DivideByZero`, `NoChannelSupport`,
    `BlockingInputOnly`, `InvalidChannelName`. (F198)
- Role: PK-verify path (signature verification for auto-update + license
  handshake). (F81, F198)
- `memxor3` SSE routine is **CBC/CFB/CTR chaining**, NOT XOR-C4
  decryptor — F25 mis-labeled. (F25)

## 7. Drawing API (F124, F206, F202, F57)

- F124 was **half-wrong** on "no drawing" — F206 confirms both retained
  and immediate modes shipped. (F124, F206)
- 10 retained-mode `DrawingAPI::*` RTTI classes. (F202 §1)
- 7 immediate-mode `ImmediateDrawingAPI::*` RTTI classes. (F202 §1)
- Classic sUNC `Drawing.new(...)` surface backend is wired. (F206)
- GPU-side render in **own Win32 layered overlay window** — not injecting
  draw calls into host render thread. (F206, F181)
- D3D11 **NOT statically wired** — only `D3DCompile` from
  `D3DCOMPILER_47.dll`; D3D11 device binding is indirect, likely resolved
  at runtime via FNV from `d3d11.dll`. (F57)

## 8. ImGui UI payload (F122, F181, F196, F57)

- Dear ImGui linked in at build time; own layered Win32 overlay window
  rendered by Potassium's process, not injected into host. (F181)
- 64 KB blob at `.rdata` VA `0x180470000` — **CORRECTED 2026-11-30**
  (Gap 10). Prior "stb_compress font + 271-entry table + ixws vocab + inline
  tail" (F122, F196) REFUTED. Actual shape: 57 KB head of UNKNOWN encoding
  (not AES/ChaCha/gzip/zlib/zstd/stb/TTF/periodic-XOR) + 6 KB XOR-C4
  string table at `0x18047e79c` with ProggyClean.ttf, sfnt tags, key names,
  ImGui color-picker strings. Pointer table is 108 entries, not 271. No
  ixws vocab present in either raw or XOR-C4 views. 757 LEA refs point
  only into the tail — the head reader is a different code path, not
  characterized at rest. See `2026-11-30-gap-closure-sweep.md` §1.
- D3D11 device binding indirect (see §7). (F181, F57)

## 9. Networking

### 9.1 mbedTLS 3.6.2 (F40, F26, F27)

- vcpkg port `bd2f1f8c2f`, Schannel TLS backend (libcurl), own mbedTLS
  inside too. (F40, F41)
- 170 ciphers, 20 curves, 13 sig algs. (F40)
- Debug triad at `0x1803b3260` et al. = `debug_print_msg` /
  `debug_print_ret` / `debug_print_buf`, NOT Windows TLS callback — F13
  mis-labeled. (F26, F27)
- `ssl_tls12_parse_new_session_ticket` confirmed, standard TLS 1.2 code
  path. (F27)

### 9.2 libcurl (F41, F42, F43, F153, F31)

- Full protocol surface: HTTP/1.0/1.1/2/3, FTP, SOCKS5. (F41)
- Schannel + mbedTLS both statically linked. (F41)
- `User-Agent: %s\r\n` template at `0x1804020B0`, **no brand/UA literal**
  at rest — supplied dynamically. (F43)
- `smtp_statemach_act` present at `FUN_180343AE0` — triggers F31's
  falsification of Plan §1 cb-install anchor `0x1803423D0` (SMTP state
  field writes `+0x6F8` into `Curl_easy->conn`, coincidence with Luau
  `preresume` byte offset). (F153, F31)

### 9.3 ixwebsocket v11.4.6 (F161, F42, F196)

- mbedTLS-only build, no OpenSSL variant. (F161)
- 5 polymorphic classes with COL + vtable (F160, F161).
- **Zero baked ws:// or wss:// URLs at rest** — all WS endpoints supplied
  at runtime. (F42)
- ixws string vocab in `0x470000` blob tail — **REFUTED 2026-11-30**
  (Gap 10). Not present in either raw or XOR-C4 views of the blob tail.
  Tail is ImGui/ProggyClean font metadata + input-handler key names, not
  ixws. ixws vocab is elsewhere (unlocated at rest). (F196 orig)

## 10. Loader chain

### 10.1 Outer Potassium.exe IS the sole injector (F175, F176, F292)

- 28.5 MB Tauri 2.11.2 + wry 0.55.1 + WebView2 Rust launcher. (F175, F176)
- TimeDateStamp 2026-11-18, MSVC link.exe 14.51, inside owner's canonical
  install dir. (F176)
- `src\injector.rs` source-path leak at outer EXE `0x0157975x..` → Rust
  injector module compiled into outer. (F292)
- Exposes MCP (Model Context Protocol) streamable HTTP server. (F175)
- **Static IAT in outer EXE**:
  `OpenProcess`, `CreateToolhelp32Snapshot`, `Process32First/NextW`,
  `CreateEventW`, `GetProcAddress`, `LoadLibraryA/W`, `DuplicateHandle`,
  `GetModuleHandleW`, `GetModuleFileNameW`, `CreateProcessW`. (F292)
- **ABSENT from static IAT**: `WriteProcessMemory`, `VirtualAllocEx`,
  `VirtualProtectEx`, `CreateRemoteThread`, `NtCreateThreadEx`,
  `QueueUserAPC`, any `Nt*` process-write surface →
  **dynamically resolved via GetProcAddress + LoadLibraryW**. (F292)
- ntdll static IAT: ONLY 3 APIs (`NtCreateKeyedEvent` /
  `NtReleaseKeyedEvent` / `NtWaitForKeyedEvent` via
  api-ms-win-core-synch-l1-2-0). (F292)
- Target string `RobloxPlayerBeta.exe` plain ASCII @ outer EXE
  `0x015797A4`. `ROBLOX_singletonEvent` plain ASCII @ `0x01486C34`. (F292)
- Singleton pattern: `CreateEventW("ROBLOX_singletonEvent")` —
  `ERROR_ALREADY_EXISTS` = Roblox-running detection; held handle =
  multi-instance block. (F292)
- **Phase C mandate:** fold Rust injector into `corvus_external` (one
  `src/injector.rs` module, not a separate exe). Dynamic-resolve all
  process-write primitives via GetProcAddress. Zero process-target
  vocabulary in `runtime.dll`.

### 10.2 F232's "inner 14.5 MB mapper" — REFUTED (F268)

Prior §10.2 ("Inner 14.5 MB Defender-blocked loader") is false. F268
enumerated both install dirs
(`...CorvusExec\OpXOyuApWKTlFzrV\` and
`...Downloads\OpXOyuApWKTlFzrV (1)\`) — the 14.5 MB file simply does not
exist. Only the 3 binaries listed in §10.1 are present.

F232's Defender flag was almost certainly on outer `Potassium.exe` (Rust
injector compiled in) or on `Potassium.dll` at drop-time — not on a
non-existent separate component. Prior references to "inner Defender-blocked
loader" throughout the index chain = retired.

### 10.3 Decompiler.exe (F173)

- Separately-shipped `Decompiler.exe` = `luau-lifter` Rust decompiler,
  **NOT the DLL loader**. (F173)

### 10.4 Auto-update (F244)

- `api.potassium.pro` discovery endpoint.
- `files.potassium.pro/version` for build check.
- `files.potassium.pro/gui_name` for shell UI update.
- CryptoPP PK-verify path (F81, F198) wired against pinned Google GTS WE1
  CA literal at `0x180485fb1` (F49). Public CA, not license verifier.

### 10.5 Tauri IPC commands (F230)

- 28 commands total.
- Named: `run_script`, `attach`, `detach`, `scripts_list`, `scripts_save`,
  `scripts_load`, `scripts_delete`, `scripts_rename`, `check_for_update`,
  `download_binaries`, MCP tool wrappers.

## 11. Anti-analysis

### 11.1 Byte-level evasion (F06, F07, F152, F163)

- **Zero real `0F 05` syscalls in `.text`** — all 8 hits are operand bytes /
  data of the surrounding instruction. **No direct-syscall surface.** (F06)
- IAT **completely encrypted at rest** (XOR-C4) — static import extraction
  requires post-decrypt. (F11)
- 35 PEB.Ldr walks + FNV-1a export-name resolver across 13 procs — zero
  IAT thunks for kernel32/ntdll APIs resolved this way. (F152 §1, §2)
- 36 PEB + 17 TEB walks across 22 unique procs. (F52)

### 11.2 Build-level (F120, F178, F179)

- Rich stamp verified untampered — no post-link scrub. Owner leaves it in.
- No `__DATE__` / `__TIME__` ASCII leaks anywhere. (F178 §5)
- No PDB path, no CV debug entry. (F178 §3)
- Empty RT_MANIFEST = **anti-identification** — strips assembly identity,
  dependency list, trustInfo. (F178 §4, F201)
- No Authenticode cert. (F178 §4, F05)

### 11.3 /GS cookie keep (F28, F52, F62, F179)

- Default MSVC `/GS` **enabled**; cookie at `0x1804DECC0` = canonical
  `0x00002B992DDFA232` (unmodified default). (F28)
- `__security_init_cookie` **not called** from DllMain — cookie stays at
  the default value. (F28)
- `__security_check_cookie` at `0x1803D6420`. (F28)
- 39,040 B RTTI type_info table in `.data`. (F62)

### 11.4 Handler table (F71, F198)

- 11.5% `.text` EH-flagged (heavy C++ usage).
- FH4 handler at `0x1803D73D0`.
- 1,279 FH4 entries / 520 unique FuncInfos.
- 34 unique exception-shaped TypeDescriptors.
- VEH: 1 handler at `0x1801F5750`. (F73 via F198)

### 11.5 Anti-tamper panic path (F151)

- F151 **corrected** earlier framing — `FUN_18022a890` is NOT
  anti-tamper CRC check. It's a malformed-JSON parse-error path inside
  an **IPC command handler** (installed via `std::function` at state+0x588
  by registrar `FUN_18022bee0`).
- MessageBox+ExitProcess branch exists, but is a parse-error terminator,
  not a tamper-detect.

## 12. RTTI catalog (F160, F189, F198, F202, F191)

- 463 total TypeDescriptors in `.data`. Shared vfptr
  `0x180435B78` = `type_info::` vtable. (F189, F160)
- Encoding: Caesar+5 on name body letters/digits; `.?A[VU]` prefix plain. (F189)
- Selectively per-library:
  - CryptoPP: 269 TDs, Caesar+5. (F155, F202 §3)
  - Luau: 71 TDs (≥60 upstream + 5 fork), Caesar+5. (F189, F202 §4, F274)
  - DrawingAPI / ImmediateDrawingAPI: 17 TDs, Caesar+5. (F202 §1)
  - ixwebsocket: 5 polymorphic TDs, Caesar+5. (F161)
  - STL: 52 TDs, 33 polymorphic resolve COL+vtable via XOR-C4
    (regex `_Node_*`, iostream chain, stringstream, iterators). (F160)
  - nlohmann JSON: **plain**, Caesar pass skipped. (F202 §2)
- Exception TDs: 34 catchable types enumerated. (F198)
- Vtable slot pointers inside `.rdata` stored XOR-C4'd; decoded values all
  land in `.text` range. (F160, F187, F274)

## 13. Licensing

### 13.1 In-process surface (F46, F47, F48, F49)

- **Zero in-process license primitives.** (F46)
- HWID path: 4-primitive combination — Volume info + DeviceIoControl +
  ComputerName + registry read. (F47)
- **No MAC harvest, no SMBIOS, no WMI.** (F47)
- Expiration: **none in-process**. (F48)
- `mbedtls_pk_verify` call = TLS 1.3 handshake sig verify, **NOT license
  signature**. (F49)
- Google GTS WE1 cert at `0x180485fb1` = **public CA literal** for TLS
  pinning, not license verifier. (F49)

### 13.2 Server-side hand-off (F244, F230)

- License enforcement happens in Tauri launcher + `api.potassium.pro`.
- `check_for_update` command (F230) wires through PK-verify filter
  (F81, F198).

## 14. Build hygiene (F28, F52, F62, F79, F120, F178, F179)

- Default MSVC /GS cookie kept, `__security_init_cookie` **not** called —
  cookie stays canonical default. (F28)
- POGO + ILTCG debug entries only; `.text` matches POGO merge pattern
  (F79, F178 §3).
- `/LTCG:INCREMENTAL` build marker present. (F79)
- Linker 14.51, VS2022 17.14+. (F120, F178, F179)
- 42 POGO entries catalogued. (F79)
- Rich header 14 comp_id/count pairs — MSVC 14.44 C/C++/utc1/cvtres/masm +
  VS2013 lib imports. (F120)

## 15. Gaps (STATUS without matching FINAL)

| STATUS fork | Scope opened, no FINAL |
|---|---|
| F143-cb-trio-STATUS | triangle reconciliation — F140/F141/F142 FINALs supersede |
| F145-* STATUS | no FINAL — see F224 for preresume handler return path |
| F170-* STATUS | — |
| F210-* STATUS | — |

See `gap-list.md` (root) for the remaining Phase C blockers (XOR-C4 decode
stub in outer EXE / PEB unlink / outer P struct / Build A vs B diff).

## 16. Corrections to earlier forks

| Fork | Correction | Source |
|---|---|---|
| F31 | `mov [reg+0x6F8], rax` at `0x1803423D0` is libcurl `Curl_easy->conn+0x6F8` SMTP SASL, NOT Luau cb.preresume | F153 |
| F32 | ZERO FNV hits for `lua_pcall` / `lua_resume` / `lua_pushcclosure` symbol names — Luau API symbols are not FNV-resolved; host-side only | F32, F15 |
| F62 | `__security_init_cookie` **NOT** called — cookie at `0x1804DECC0` stays canonical default `0x00002B992DDFA232`, not randomized | F28 |
| F120 | TimeDateStamp `0x6AF4F379` decodes to **2026-11-11 23:00:09 UTC**, not 2026-10-19; linker confirmed 14.51 (VS2022 17.14+) | F178 §1-2 |
| F127 | **43** real UTF-16 strings in `.rdata`, not F64's 144 (which counted encoded fragments); 3 confirmed `LoadLibraryW` DLL names: `iphlpapi`, `kernel32`, `security`, `secur32` | F127 |
| F202 | nlohmann JSON RTTI stored PLAIN per-library — **REFINED 2026-11-30** (Gap 5): nlohmann **v3.12.0** is plain (2 TDs), nlohmann **v8.67.5** is encoded (5 TDs). 478 TDs total: 13 plain / 449 identifier-shifted / 16 fully-shifted. std appears in all three forms, plain and encoded interleave. Rule NOT derivable from RTTI namespace alone — translation-unit grouping needed. | F202 orig, Gap 5 |
| F141/F142 | 3 "Luau userthread triangle" VAs (`0x1803423D0`, `0x18034C2DF`, `0x18034C2E6`) — **REFUTED 2026-11-30** (Gap 6): all three sites are libcurl, NOT Luau cb-install. 0x1803423D0 = SMTP state-machine (strings: EHLO/HELO/SERVERGREET); 0x18034C2DF = tail chunk of FUN_18034bb50 (SMB error string); 0x18034C2E6 is NOT an install — it's a const clear `mov qword [rdi+0x6a8], 0`. Base objects trace to `[param_1+0x18]` of libcurl procs, not to gS. Potassium's real Luau cb-install site is elsewhere (Gap 6b). | F141/F142 orig, Gap 6 |
| F204 | DllMain is **NOT** a self-resolver — IAT/IMPORT/TLS/Debug all XOR-C4'd; Windows loader cannot parse the image; external manual-mapper **must** decrypt before DllMain executes | F204 |
| F205-inject | NO injection primitives in outer `Potassium.exe` static IAT — all dynamically resolved via GetProcAddress + LoadLibraryW (F292 extends) | F205-inject, F292 |
| F232 | "Inner 14.5 MB Defender-blocked loader" DOES NOT EXIST on disk — F232's Defender flag was on outer `Potassium.exe` or on `Potassium.dll` at drop-time | F268 |

## 17. Plan deltas for `Plans/2026-11-29-potassium-copy-pivot.md`

### §1 — cb-install real VAs — **SUPERSEDED 2026-11-30 by Gap 6**

The entire "userthread triangle at 0x18034BD04 / 0x18034C2DF / 0x18034C8D5"
claim is REFUTED. Those sites are libcurl SMTP / SMB / FTP state-machines,
not Luau. Base register traces to `[param_1+0x18]` of a libcurl proc, not
to gS. Pattern collision with `gS+0x6A8/0x6B8/0x6F8` is coincidental.

Potassium's real Luau cb-install site is unlocated at rest — **Gap 6b**
opened to find it. CorvusExec's Phase C cb-install MUST be driven from
first-principles against `runtime.cpp` constants (`gS+0x6A0/0x6A8/0x6F8`),
not byte-copied from these libcurl VAs.

See `2026-11-30-gap-closure-sweep.md` §1 and `2026-11-30-gap-list.md` Gap 6.

### §2 — PE posture ground-truth

- **Export count: 0 CONFIRMED byte-level.** (F200)
- **Resources: single 0x91-byte RT_MANIFEST only**, empty `<assembly>` body;
  no identity, no dependency, no trustInfo. (F201)
- **Enigma unpacker: FALSIFIED.** `.text` is plaintext MSVC-emitted x64,
  entropy 5.29-6.55, no packer. (F09 + F257 seal)
- **/GS kept.** `__security_check_cookie` at `0x1803D6420`, cookie at
  `0x1804DECC0` = canonical default. **Do not add `__security_init_cookie`
  call** — Potassium doesn't. (F28, F52, F62)
- **DllMain is NOT self-resolver.** Image requires external manual-map
  with XOR-C4 decrypt pass before DllMain. (F204)
- **DllCharacteristics 0x0160** — no `GUARD_CF`. (F179)
- **Caesar+5 + XOR-C4 are orthogonal.** Both apply; Caesar on TD name
  field only, XOR-C4 on COL + full vftable + all `.rdata` metadata
  directories. **Phase C must apply BOTH** at post-link time. (F274)

### §3 — Phase C scope corrections

- **No Enigma unpacker needed.** Potassium is plain MSVC. (F257)
- **Loader ≡ outer Tauri EXE**, not a separate 14.5 MB sidecar.
  `corvus_external/` already follows this model (Tauri 2.x Rust
  shell). (F268, F292)
- Runtime DLL stays pure payload — 0 process-target vocabulary, 0 injection
  APIs (not even via GetProcAddress at IAT level).
- Injection primitives live in `corvus_external/src/injector.rs` only,
  dynamically resolved. (F292)
- **Loader IAT**: outer launcher has 28 DLLs, 517 APIs, imphash
  `f74d89b5b630e867387f7f9e4c5b1454`, `requireAdministrator` manifest, no
  SECURITY directory. (F207)
- **CryptoPP full link is mandatory** for PK-verify path (auto-update +
  license handshake). RSA-OAEP<SHA256>+MGF1 surface required. (F81, F198)

### §4 — Anti-analysis checklist to match

- Zero direct-syscall surface — use FNV-1a export-name resolver for
  kernel32/ntdll API calls. Seed `0x811C9DC5`, prime `0x01000193`,
  per-call-site Fibonacci mix `0x9E3779B97F4A7C15`. (F152 §2)
- XOR-C4 all `.rdata` structures (IAT, IMPORT, LOAD_CONFIG, TLS, Debug,
  CRT XCU ctor list, RTTI COL/CHD/vtable slots, full vftables incl.
  COL back-pointer at vftable[-8]). (F07, F123, F160, F204, F274)
- Caesar+5 RTTI per-library (CryptoPP, Luau, DrawingAPI, ixws). Skip
  nlohmann. (F189, F202)
- Empty RT_MANIFEST (no identity). (F201)
- Keep Rich stamp untampered (don't scrub — Potassium doesn't). (F120)
- No `__DATE__` / `__TIME__` leaks. (F178 §5)
- No Authenticode cert. (F05)
- No PDB path, no CV entry. (F178 §3)

### §5 — Luau integration pattern to mirror

- Host-L capture via cb-install triangle on `gS+0x6B8/0x6A8` (userthread +
  interrupt-NULL). (F141, F142)
- Build-specific gS base offset: `cb @ gS+0x6A0` for Roblox 0.747+
  (not upstream 0x638). (F282)
- No embedded VM. Ride host. (F15)
- Compiler: port Potassium's `RobloxEncoder@@BytecodeEncoder@Luau` subclass
  pattern — derive own encoder from Luau base. (F202 §4)
- **CorvusExec can bundle plain upstream Luau 0.670**, not the Roblox fork
  (we consume already-compiled bytecode; parser-side fork classes don't
  matter). (F274 §11)

## 18. Standing-order audit

- **Owner directive #20** (Invisibility ≠ Survival): Potassium is invisible
  to Hyperion YARA scan. Framing "survive t+45s" wrong. Right framing:
  scan returns no match, bad_cert bypass, YARA rule miss. (MEMORY #20)
- **Owner directive #21** (byte-cite ref binaries before claiming parity):
  this master-index is byte-cited back to source forks that each opened
  Potassium.dll. Posture-ground-truth + F120 + F178 constitute the ref
  binary opening of record for this session.
- **Owner directive #22** (byte-cite scanner API before probe design):
  t+45s kill is downstream of VAD lane. `NtQueryVirtualMemory(class=2)`
  returns plain `shell32.dll` — iter420 passes bad_cert lane. Kill is
  content-hash or YARA rule match, NOT bad_cert.

## 19. Build inventory — A vs B (F268 §1, F274 header, F292 §1)

Two distinct `Potassium.dll` builds on disk:

| Label | Path | Size | SHA256-16 | Notes |
|---|---|---|---|---|
| Build A | `...CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll` | 10,548,736 | `e3a333838daa64d2…` | Nov 12 era, all F01-F212 cite this |
| Build B | `...Downloads\OpXOyuApWKTlFzrV (1)\bin\Potassium.dll` | 10,582,016 | `2f7e7a1ca9642aab…` | Nov 29, +33,280 B vs A |
| Outer EXE | `...Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe` | 28,502,528 | `f598bb944f5b8317…` | 28.5 MB Tauri injector, ships with install (1)\ only |

F292 confirms **both DLLs have zero process-target vocabulary** (identical
zero-hit counts) — delta is internal-only. Phase B diff candidate
(deferred): what the 33 KB growth adds. Could be new UNC fn, new RTTI, new
blob. See `gap-list.md` Gap 4.

## 20. Bibliography

Source forks read first-pass this session (synthesis-only):

- Ground truth: posture-ground-truth, INDEX-2026-11-29
- PE structure: F01, F02, F03, F04, F05, F08, F61, F62, F66, F67, F91, F93,
  F120, F178, F179, F200, F201, F207
- Obfuscation: F07, F09, F11, F14, F22, F23, F25, F26, F27, F29, F64, F77,
  F122, F123, F127, F163, F196, F257, F274
- DllMain / bootstrap: F10, F11, F123, F174, F204, F292
- Luau: F15, F31, F32, F33, F34, F36, F37, F38, F39, F121, F140, F141, F142,
  F143, F153, F189, F202, F205-luau, F274, F275, F282
- CryptoPP: F25, F29, F81, F108, F155, F198, F202
- Drawing / ImGui: F57, F122, F124, F181, F196, F206
- Networking: F26, F27, F40, F41, F42, F43, F49, F153, F161
- Loader: F172, F173, F174, F175, F176, F204, F205-inject, F207, F230, F244,
  F268, F292
- Anti-analysis: F06, F11, F28, F52, F71, F73, F151, F152, F163, F179, F198
- RTTI: F160, F187, F189, F191, F192, F198, F202, F274
- Licensing: F46, F47, F48, F49

## 21. Stop

Synthesis closed. Open gaps tracked in `gap-list.md` (root). Phase C starts
when gaps close or owner accepts them as deferred.

Co-Authored-By: Claude Opus 4.7 <noreply@anthropic.com>
