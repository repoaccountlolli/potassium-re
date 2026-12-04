# Sweep D: Tauri-embedded resources in outer Potassium.exe

Target: `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe`
SHA256 `f598bb944f5b83171dddd29e2633c1be0e37c9e9b1ae7d22d41d4843897259d1`, 28,502,528 bytes, PE32+ x86_64, ImageBase `0x140000000`, SizeOfImage `0x1B35000`.
Version resource: 1.8.0.0, CompanyName `pot`, FileDescription/ProductName `Potassium`.

## Method and provenance

- REA `open_binary`, `inspect_pe_resources`, `inspect_pe_load_config`, `inspect_pe_certificates` ran on the target (SHA matched). Evidence IDs: resources `ev_d40a4cd0...b3d8`, load-config `ev_0d401030...8967b`, certificates `ev_3c898383...343e`.
- REA `read_bytes` failed on the first two calls (`provider_timeout`, response over MCP budget). Re-open then returned identity `Potassium.dll` sha `e3a33383...2233` at `CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll` with 0 bytes. That is a different binary, so no REA byte read is used here. Evidence `ev_31d3fe86...20b4`.
- REA `search_bytes` and `search_strings` were not run, because the REA session was unreliable after that mismatch.
- All byte claims below come from a local Python 3.12 + pefile script reading the target file directly (offsets are file offsets, RVAs and VAs as labelled). Scripts are in `C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\tauri\` (inv.py to inv5.py).
- Not verified: decompression of any asset (codec not identified), uncompressed sizes, and the Tauri config (`tauri.conf.json`) content.

## Sections (byte-cited, from pefile)

| Section | VA | VSize | RawOff | RawSize | Chars | Shannon H |
|---|---|---|---|---|---|---|
| .text | 0x00001000 | 0x00E9F2C7 | 0x00000400 | 0x00E9F400 | 0x60000020 | 6.256 |
| .rdata | 0x00EA1000 | 0x00B8C2C0 | 0x00E9F800 | 0x00B8C400 | 0x40000040 | 7.381 |
| .data | 0x01A2E000 | 0x0000B470 | 0x01A2BC00 | 0x00008C00 | 0xC0000040 | 3.962 |
| .pdata | 0x01A3A000 | 0x000D1574 | 0x01A34800 | 0x000D1600 | 0x40000040 | 6.820 |
| .rsrc | 0x01B0C000 | 0x0001BAE0 | 0x01B05E00 | 0x0001BC00 | 0x40000040 | 7.973 |
| .reloc | 0x01B28000 | 0x0000CFE4 | 0x01B21A00 | 0x0000D000 | 0x42000040 | 5.487 |

- Overlay: 0 bytes. Last section raw end `0x1B2EA00` = file size.
- .rdata is the frontend store. Plaintext asset names live there, and so do the compressed asset bodies (section 4).

## 1. PE resource table (REA inspect_pe_resources, complete, 30 entries, 13 resources)

Type IDs: 3 = RT_ICON, 14 = RT_GROUP_ICON, 16 = RT_VERSION, 24 = RT_MANIFEST. No RT_RCDATA (10) and no RT_HTML. Language for all is 1033 (en-US).

| # | Type | Name | File off | Size | sha256 (first 16) | First 64 bytes |
|---|---|---|---|---|---|---|
| 0 | RT_ICON | 1 | 0x01B062B0 | 59391 | bcd214f811440906 | 89 50 4e 47 0d 0a 1a 0a ... IHDR w=0x100 h=0x100 (256x256) 8bit RGBA |
| 1 | RT_ICON | 2 | 0x01B14AB0 | 20422 | f09cdb6d035bc95f | PNG IHDR 128x128 RGBA |
| 2 | RT_ICON | 3 | 0x01B19A78 | 13260 | 176f4937e1baa8fb | PNG IHDR 96x96 RGBA |
| 3 | RT_ICON | 4 | 0x01B1CE48 | 6912 | a7fa29772b1fc68f | PNG IHDR 64x64 RGBA |
| 4 | RT_ICON | 5 | 0x01B1E948 | 3764 | f13169338a189da3 | PNG IHDR 48x48 RGBA |
| 5 | RT_ICON | 6 | 0x01B1F800 | 2985 | 8d684c71c006a90d | PNG IHDR 40x40 RGBA |
| 6 | RT_ICON | 7 | 0x01B203B0 | 1886 | d06407e54ed00e67 | PNG IHDR 32x32 RGBA |
| 7 | RT_ICON | 8 | 0x01B20B10 | 1188 | 71597189450f8a3c | PNG IHDR 24x24 RGBA |
| 8 | RT_ICON | 9 | 0x01B20FB8 | 983 | 7ffe14a13e9abbd4 | PNG IHDR 20x20 RGBA |
| 9 | RT_ICON | 10 | 0x01B21390 | 656 | 663b1eaabe4dc5c2 | PNG IHDR 16x16 RGBA |
| 10 | RT_GROUP_ICON | 32512 | 0x01B21620 | 146 | e65971f938ea430b | `00 00 01 00 0a 00` (count 10), 14-byte entries, IDs 1..10 |
| 11 | RT_VERSION | 1 | 0x01B060E0 | 464 | 97a6e26fee51b13b | `d0 01 34 00 00 00 56 00 53 00 5f 00 56 00 45 00 52 00 53 00 49 00 4f 00 4e 00` (VS_VERSION_INFO, UTF-16) |
| 12 | RT_MANIFEST | 1 | 0x01B216B8 | 549 | 49d55edc0637820d | `20 3c 61 73 73 65 6d 62 6c 79 20 78 6d 6c 6e 73 3d 22 75 72 6e 3a 73 63 68 65 6d 61 73 2d 6d 69 63 72 6f 73 6f 66 74 2d 63 6f 6d 3a 61 73 6d 2e 76 31 22` (`<assembly xmlns="urn:schemas-microsoft-com:asm.v1" ...`) |

Payload RVAs (REA): 28361904, 28421296, 28441720, 28454984, 28461896, 28465664, 28468656, 28470544, 28471736, 28472720 (icons 0-9), 28473376 (group), 28361440 (version), 28473528 (manifest). VA = 0x140000000 + RVA.

The 10 icons are PNG, and the group lists them in order 256, 128, 96, 64, 48, 40, 32, 24, 20, 16. All 10 declared sizes match. The group ID 32512 is `IDI_APPLICATION` (Win32 header constant, not read from the image). Total icon payload = 59391+20422+13260+6912+3764+2985+1886+1188+983+656 = 111,447 bytes. Icon count is 10 images across 10 sizes, one group. The app icon is a generic set of PNG sizes, not a sprawling asset set.

## 2. Manifest and version text (verbatim)

Manifest (549 B, UTF-8):
```
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <dependency><dependentAssembly><assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/></dependentAssembly></dependency>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges>
    <requestedExecutionLevel level="requireAdministrator" uiAccess="false"/>
  </requestedPrivileges></security></trustInfo>
</assembly>
```
Note: `requireAdministrator` in the manifest. Version info: FileVersion 1.8.0.0, ProductVersion 1.8.0.0, FileFlags 0x0, FileOS 0x40004 (NT Win32), FileType 0x1 (app). StringFileInfo: CompanyName `pot`, FileDescription `Potassium`, FileVersion `1.8.0`, ProductName `Potassium`, ProductVersion `1.8.0`. No LegalCopyright or OriginalFilename.

## 3. Compressed blobs (zstd / brotli / gzip)

- zstd frame magic `28 B5 2F FD`: **0 hits** in the whole file. The frontend is not zstd-framed.
- Brotli: `CE B2 CF 81` gives 0 hits. That string is not a brotli file magic (brotli has no magic), so this check is weak evidence. Recorded as a negative only.
- gzip `1F 8B 08`: 2 hits, at 0x0102213D and 0x0142388A. Unverified as real streams (random byte chance in 28 MB is non-zero). Treated as noise.
- zlib `78 DA` and `78 9C`: many hits (50+ each), consistent with chance in a 28 MB binary. Not used.
- Compressed asset payload (main finding): the high-entropy runs in .rdata (16 KiB blocks, threshold H >= 7.2) are:
  - **File 0x00EA3800-0x01487800** (VA 0x140EA3800-0x141487800), size 6,176,768 B (5.89 MiB), avg H 7.985. Inside .rdata. This is the frontend asset body store.
  - **File 0x0166B800-0x0168F800**, size 147,456 B (0.14 MiB), avg H 7.989. A second blob, not mapped to a name in this pass.
  - Total high-entropy in .rdata: 6,324,224 B (6.03 MiB).
- Codec of these blobs is not identified (not zstd, not gzip at the block start). Uncompressed size is not measured.

Asset-name table (plaintext) sits interleaved just before the body store, at file 0x00EA1DF0 through 0x01482176 (see section 4).

## 4. Asset-name inventory (plaintext, from .rdata)

Distinct hashed Vite-style asset paths (`/assets/...`), file offset of first hit:

| Path | Offset | Kind |
|---|---|---|
| /assets/codicon-ngg6Pgfi.ttf | 0x00EA1DF0 | font (VS Code / Monaco icon font) |
| /assets/sirmeme-DUY5y68l.png | 0x00EAF70F | image |
| /assets/index-4cA48_vg.css | 0x00EE3877 | stylesheet (app) |
| /assets/login-winter-BFGsRurw.svg | 0x00EED08F | image |
| /assets/webview-BXC5HnUp.js | 0x00EF4FE8 | script (Tauri webview) |
| /assets/editor.worker-DyuDvpVp.js | 0x00EF540E | script (editor web worker) |
| /assets/noto-color-emoji-CMrwBpqa.woff2 | 0x00F06600 | font |
| /assets/rubik-latin-400-DciEWReP.woff2 | 0x010E2E52 | font |
| /assets/jetbrains-mono-latin-400-V6pRDFza.woff2 | 0x010E859E | font |
| /assets/login-bg-BHqJBpQS.jpg | 0x010ED878 | image |
| /assets/index-DB7bQb-0.js | 0x011FD298 | script (app entry) |
| /assets/login-halloween-DKJwyBeq.png | 0x012D930C | image |
| /assets/rubik-latin-450-italic-CBZkupeb.woff2 | 0x01482176 | font |

Other path strings near the table: `/index.html` (x4, first at 0x010E2CBA), `/favicon.ico` (x3, first at 0x016FC412), `/vite.svg` (0x010E82CE), `/tauri.svg` (0x011FCD85). These are the Vite/create-tauri-app template files.

Extension set of the real assets: `.html`, `.js`, `.css`, `.ttf`, `.woff2`, `.svg`, `.png`, `.jpg`, `.ico`. Not present as real assets: `.wasm`, `.map` (only one `.map` token in filler), `.json` (only in filler).

**Decoy filler warning.** Around 0x016E1DBC to 0x0170xxxx, and at 0x016FDF80 to 0x0170xxxx, the plaintext is generated noise. Examples: `primetellsturns0x600.jpg` (0x016E7066), `whateverprobablyrecoverybaseballjudgmentconnect..css` (0x016EEAD8), `ternexportswindowsChannelillegalneutralsuggest_headersigning.html` (0x016EB41E), and an `index.html` body of lorem-style words mixed with `<script>`/`<style>` tags (0x016FDF80 to 0x01700xxx). These names and texts do not match real assets and do not map to the asset table. They are treated as padding or decoys, not shipped files. Do not count them in the inventory.

## 5. Frontend tech stack verdict

- **Build tool: Vite (high confidence).** Hashed names `index-DB7bQb-0.js`, `index-4cA48_vg.css`, `editor.worker-*.js` match Vite output. `vite.svg` and `tauri.svg` match the create-tauri-app Vite template.
- **Framework: not determined.** The JS bodies are compressed, so no `react-dom`, `createRoot`, `__vitePreload`, `createApp`, `svelte`, `preact` literal appears in plaintext. Plaintext `Solid` hits at 0x149CBD9 and 0x14AD651 were not inspected, so they are not counted as framework evidence. Verdict: unverified. Could be React, Vue, Svelte or Solid, but the evidence is absent, not negative.
- **Plain HTML: no.** Hashed bundles and `/index.html` with module scripts point to a bundled app.

## 6. Monaco editor

- **Presence: yes (likely), not directly confirmed.**
- Evidence for: `/assets/editor.worker-DyuDvpVp.js` (0x00EF540E), `/assets/codicon-ngg6Pgfi.ttf` (0x00EA1DF0; codicon is the VS Code/Monaco icon font), and the plaintext `monarch` token at 0x016EB7CC (Monaco's tokenizer naming).
- Negative evidence: literal `monaco`, `monaco-editor`, `monaco.editor`, `editor.main`, `/vs/`, `StandaloneCodeEditor`, `createModel`, `ITextModel`, `ModelService`: **0 hits**. The bundle is minified and compressed, so the absence is not proof.
- Size estimate: not measured. The whole compressed asset store is ~5.9 MiB, which bounds Monaco plus the app. The task estimate (5-10 MB) cannot be confirmed here.
- Other editors: `tiptap`, `ProseMirror`, `CodeMirror`, `@codemirror`, `lezer`, `xterm`: 0 hits. `vscode-textmate`: 0 hits.

## 7. Tauri runtime strings

- `tauri://localhost` (0x0148A1A0), `https://tauri.localhost` / `http://tauri.localhost` (fragments near 0x0148D770).
- `window.__TAURI_INTERNALS__.invoke(...)` and `runCallback` (0x014883B8), `plugin:__TAURI_CHANNEL__|fetch` and `Tauri-Channel-Id` (0x01488390, 0x016BA0D8).
- Core script names: `ipc.js` (0x016BAAF8), `process-ipc-message-fn.js` (0x0157D9CC), `isolation_secure.js` (0x0157E1D4). The literal `isolation://` scheme: **0 hits**.
- `__TAURI_SCRIPT_NONCE__` and `__TAURI_STYLE_NONCE__` template at 0x0148D8B6 and 0x0148D8D5. Full template: `script-src __TAURI_SCRIPT_NONCE__ style-src __TAURI_STYLE_NONCE__` (0x0148D8AC).
- `asset://`: 0 hits. `ipc://`: 0 hits.
- `Access-Control-Allow-Origin` and `Content-Security-Policy` header names at 0x0157E838 region, from `tauri-2.11.2\src\protocol\tauri.rs`.
- Crate paths confirm `tauri-2.11.2` (`[crates]\index.crates.io-...\tauri-2.11.2\src\manager\webview.rs`).
- Other plaintext list (0x0148A1A0 area): `claude-code Claude Code`, `codex Codex`, `cursor Cursor`, `vscode VS Code`, `Potassium`. This is an editor/import list, not a web asset.

## 8. CSP string

- **Literal CSP policy value: not found.** The only plaintext CSP fragments are the Tauri injection template (`script-src __TAURI_SCRIPT_NONCE__ style-src __TAURI_STYLE_NONCE__`) and the header name.
- Verdict: the shipped CSP is either absent (no `security.csp` in config), or inside the compressed asset/config store. Not determined.

## 9. Load config and TLS (REA inspect_pe_load_config, observed)

- TLS directory RVA 0x01743980 (size 0x28). One TLS callback: VA `0x140B7C820` (RVA 12044320), file offset 12041248, section `.text`. Callback array at file offset 15340160 (VA 0x140EA2A80).
- Load config RVA 0x01743640 (size 0x140, `Size` 320). Security cookie VA `0x141A323C0` (.data). `GuardFlags` 0x100 = `IMAGE_GUARD_CF_INSTRUMENTED` (inferred from flag bit, not instruction-verified). CF function count 0. No SafeSEH on PE32+.
- So Tauri injects no extra TLS callback beyond the single one above. The callback's contents are not disassembled here.

## 10. Certificates

- IMAGE_DIRECTORY_ENTRY_SECURITY absent (REA `inspect_pe_certificates`, 0 entries). The binary is unsigned, as far as this table shows. Catalog or overlay signing is not ruled out, but no overlay exists (section 0 above).

## 11. Import surface (pefile, supporting data)

Import descriptors: 26 DLL entries (pefile). Notables: `kernel32.dll` (131), `user32.dll` (121), `ntdll.dll` (9), `ws2_32.dll` (21), `bcrypt.dll` (1), `bcryptprimitives.dll` (1), `advapi32.dll` (5), `dwmapi.dll` (3), `ole32.dll` (10), `MSVCP140.dll` (36), and 8 `api-ms-win-crt-*` sets. No exports.

## Summary (what is shipped)

| Item | Result |
|---|---|
| PE resources | 13 resources: 10 RT_ICON PNGs (256 down to 16), 1 RT_GROUP_ICON, 1 RT_VERSION, 1 RT_MANIFEST. No RT_RCDATA, no HTML resource. |
| Frontend storage | Not in PE resources. Stored in .rdata: plaintext asset names + ~5.9 MiB compressed asset bodies (codec unknown). |
| zstd frames | 0 |
| Frontend stack | Vite-built. Framework not determined. |
| Monaco | Likely yes (editor.worker + codicon + monarch). Literal Monaco markers absent. Size unmeasured. |
| CSP | Literal policy not found. Only the nonce injection template. |
| TLS callbacks | 1 (`0x140B7C820`, .text) |
| Signature | None |
| Overlay | None |

Open items (not done here): decompress the compressed .rdata asset store to measure real file sizes and confirm the framework and Monaco; run REA `search_bytes` and `search_strings` once the REA session is healthy (its read_bytes returned another binary's identity, so an REA session reset is needed first).
