# Sweep H: offvault inventory + OpXOyuApWKTlFzrV analysis

Date: 2026-11-30. Scope: enumerate offvault and every out-of-tree Potassium-family location; analyze the folder name `OpXOyuApWKTlFzrV`. Read-only on all sources. No file in Downloads, AppData, or Desktop was modified. Sensitive content (a session token and a third-party script list) is recorded by presence only.

Evidence sources:
- `Test-Path` / `Get-ChildItem` on the paths below (PowerShell, this session).
- Hash manifest: `C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\manifest-potassium-trees.tsv` (19,588 rows; SHA256 first 16 hex; WebView2 caches and `monaco/` excluded from the manifest only).
- Direct `sha256` on the binaries listed in section 2.
- Grep over `C:\Users\dasti\Desktop\Potassium-RE` (coverage column).

---

## 1. Location check (brief vs reality)

| Brief / MEMORY path | Exists | Evidence |
|---|---|---|
| `C:\Users\dasti\Documents\CorvusArchive_offvault\` | NO | `Test-Path` False. `Documents\` holds only `My Music`, `My Pictures`, `My Videos`, `desktop.ini`. |
| `...\CorvusArchive_offvault\_steal-extracts\` | NO | Parent absent. Potassium-RE `_status\2026-11-29-F20-potassium-vs-real-diff-STATUS.md:11-12` cites it, and `outer-exe\_sources\2026-11-29-F20-potassium-vs-real-diff.md:24` states "those paths do not exist". Consistent. |
| `...\archive-dumpster-2026-11-21\` | NO | Parent absent. |
| `...\old-vault-heavy-2026-11-21\` | NO | Parent absent. |
| `...\root-cruft-2026-11-20\OpXOyuApWKTlFzrV\` | NO | Parent absent. MEMORY reference is stale. |
| `Downloads\CorvusExec\OpXOyuApWKTlFzrV\` | YES | Real "Build A" copy. See section 2. |
| `Downloads\OpXOyuApWKTlFzrV (1)\` | YES | Real "Build B" copy. See section 2. |
| `CorvusExec\...\refs\_quorum-peek\v2-nov\Bin\Madium-Module.dll` | NO | `refs\` contains only `luau-master\` and `roblox-2c6fd5e09aaf4cfa\` (RobloxPlayerBeta.exe 143,850,960 B, .dll 17,910,768 B, 2026-11-25). `Get-ChildItem -Filter Madium-Module.dll` under `C:\Users\dasti\Desktop\CorvusExec` returned nothing. MEMORY's "8.2 MB Aug 2026 build" claim is false. |
| `Desktop\Potassium-RE\` | YES | 534 files across 16 subdirs plus `archive\`, `synthesis\`, `_gap_closure\`, `_status\`, `_empty\`. |

Conclusion: the offvault tree described in CLAUDE.md, MEMORY, and the brief is not on disk. The Potassium binaries the docs cite under `Documents\CorvusArchive_offvault\...` actually live under `Downloads\`. Potassium-RE F232 (`injection-peb\_sources\2026-11-29-F232-injector-helper.md:71`) and the README cite the offvault path for `Potassium.exe` and the Build A/B DLLs. The Build A/B DLL paths in the master index and README use `Downloads\`, so they are correct.

---

## 2. Full inventory of Potassium-family material outside Potassium-RE

Format: path | bytes | SHA256-16 | mtime | classification | in Potassium-RE?

### 2a. Potassium builds and the name-folder copies

| Path | Bytes | SHA256-16 | mtime | Class | In Potassium-RE? |
|---|---|---|---|---|---|
| `Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll` | 10,548,736 | e3a333838daa64d2 | 2026-11-12 18:26 | Build A runtime DLL | YES (master-index line 634; README DLL-A) |
| `Downloads\OpXOyuApWKTlFzrV (1)\bin\Potassium.dll` | 10,582,016 | 2f7e7a1ca9642aab | 2026-11-29 08:41 | Build B runtime DLL | YES (master-index 635; README DLL-B) |
| `Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe` | 28,502,528 | f598bb944f5b8317 | 2026-11-29 08:41 | Outer Tauri injector (sole injector) | YES (master-index 636) |
| `Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Decompiler.exe` | 2,788,352 | eb9cdc2394b3a807 | 2026-11-12 18:26 | Shipped decompiler tool | Covered (39 grep hits) |
| `Downloads\OpXOyuApWKTlFzrV (1)\bin\Decompiler.exe` | 2,788,352 | eb9cdc2394b3a807 | 2026-11-29 08:41 | Identical to Build A copy | Covered |
| `Downloads\CorvusExec\OpXOyuApWKTlFzrV\` (no `Potassium.exe`) | — | — | — | Build A folder has `Potassium.exe.WebView2\` runtime data (July 2026 timestamps) but NO `Potassium.exe` | Not documented |
| `scratchpad\Potassium_launcher.exe` | 28,502,528 | f598bb944f5b8317 | 2026-11-29 22:37 | Byte-identical copy of the outer EXE, from an earlier session | Covered (3 grep hits) |

Build A vs B diff (both from manifest): `Potassium.dll` +33,280 B; `Potassium.exe` present only in B; `Decompiler.exe` byte-identical; `msvcp140.dll`, `vcruntime140.dll`, `vcruntime140_1.dll`, the three `.lnk` files byte-identical (SHA prefixes 0f885b509a685d2b, d5e4d9a3e835fa67, 1f2d41c4aa5db0bc, 006d6168d27c62c3, 00ee5ac203f530c2, 24ab09465ffc09f8). Build A also has `WebView2Loader.dll` (159,816 B, 4cd3ffd5f5212243, 2026-07-16) that B lacks.

### 2b. Distribution archives

| Path | Bytes | SHA256-16 | mtime | Class | In Potassium-RE? |
|---|---|---|---|---|---|
| `Downloads\OpXOyuApWKTlFzrV.zip` | 13,877,766 | e6a9612ab42a8c78 | 2026-11-21 16:02 | Potassium distribution zip | NO (0 grep hits for zip name) |
| `Downloads\OpXOyuApWKTlFzrV (1).zip` | 13,877,766 | e6a9612ab42a8c78 | 2026-11-29 08:40 | Same bytes as the Nov-21 zip | NO |
| `Downloads\Velocity.zip` | 15,761,227 | d29751aeeb29b35b | 2026-11-26 16:27 | Velocity distribution zip | NO |

Zip member list (both Potassium zips, identical): `Potassium.exe` (28,502,528 B, member date 2026-11-19), `msvcp140.dll`, `vcruntime140.dll`, `vcruntime140_1.dll`, `autoexec.lnk`, `scripts.lnk`, `workspace.lnk`. Seven entries, no top-level folder.

### 2c. Velocity

| Path | Bytes | SHA256-16 | mtime | Class | In Potassium-RE? |
|---|---|---|---|---|---|
| `Desktop\Velocity.exe` | 36,201,921 | 48f1689eb31a2ab4 | 2026-11-26 16:30 | Velocity executor binary | NO (0 hits) |
| `AppData\Local\Velocity\` | 341 manifest rows | — | to 2026-11-26 | Install dir; contains `assets\...\luau-lsp\luau-lsp.exe` (17,116,672 B, 0da4f09d474e4107, 2026-07-14) and WebView2 cache | NO |

### 2d. Madium

| Path | Bytes | SHA256-16 | mtime | Class | In Potassium-RE? |
|---|---|---|---|---|---|
| `AppData\Local\Madium\Bin\Madium.exe` | 13,632,512 | 4991360991af92f7 | 2026-11-19 18:46 | Installed Madium executor | NO (0 hits for Madium.exe) |
| `AppData\Local\Madium\Bin\lsp\luau-lsp.exe` | 16,916,992 | 9e85ce9370f208c9 | 2026-09-23 19:35 | Bundled LSP | NO |
| `AppData\Local\Madium\Installer\flutter_windows.dll` | 21,284,864 | 67db13c69a0ce932 | 2026-08-07 11:13 | Installer runtime | NO |
| `AppData\Local\Madium\Installer\MadiumInstaller.exe` | 209,408 | 8c9725da60ce4556 | 2026-08-13 12:36 | Installer | NO |
| `AppData\Roaming\Madium\` | 0 rows mapped | — | 2026-11-19 | Roaming data dir (manifest did not enumerate) | NO |

`Madium-Module.dll` (the MEMORY reference, 8.2 MB) is not on disk anywhere in the searched trees. `Madium.exe` is the installed binary that the MEMORY reference should point at.

### 2e. Real (covered by F20)

| Path | Bytes | SHA256-16 | mtime | Class | In Potassium-RE? |
|---|---|---|---|---|---|
| `AppData\Local\Real\real-3.2.3\Real.exe` | 17,277,440 | caefbd7fb5a033c4 | 2026-11-18 20:26 | Real top-level exe | Covered (F20, `real-3.2.3` grep 2 hits) |
| `AppData\Local\Real\real-3.2.3\bin\Real.exe` | 10,337,808 | dcc7466a1eb792f5 | 2026-11-24 18:28 | Real bin exe (different hash from top-level) | Covered |
| `AppData\Local\Real\real-3.2.3\bin\Real.dll` | 4,944,656 | b0c3d94519044bc9 | 2026-11-24 18:28 | Real DLL | Covered |
| `AppData\Local\Real\real-3.2.3\bin\real-mcp.exe` | 1,699,840 | a0bab6aa3850460f | 2026-11-02 17:29 | Real MCP helper | NO |
| `AppData\Local\Real\real-3.2.3\bin\luau-lsp.exe` | 17,826,816 | 3c834f9402c82681 | 2026-11-02 17:29 | Bundled LSP | NO |
| `AppData\Local\Real\real-3.2.3\bin\Spoofer.exe` | 3,206,672 | 38a0c331f536e3f3 | 2026-10-03 18:38 | Spoofer tool | NO |
| `AppData\Local\Real\Update.exe` | 8,559,104 | b42d62f0e5275ed8 | 2026-10-03 18:38 | Updater | NO |
| `AppData\Local\Real\setup.log` | 17,386 | — | 2026-11-26 16:19 | Install log (not yet read) | NO |

Real has two different `Real.exe` binaries (top-level 17.3 MB and `bin\` 10.3 MB). Potassium-RE F20 cites only one. Both were not compared in this sweep.

### 2f. Potassium runtime data (`AppData`)

| Path | Rows | Bytes | Class | In Potassium-RE? |
|---|---|---|---|---|
| `AppData\Local\com.pot.potassium-tauri\` | 461 | — | Tauri WebView2 store and Speech Recognition DLL copy | Covered (2 grep hits) |
| `AppData\Roaming\com.pot.potassium-tauri\` | 2 | — | Roaming settings | Covered |
| `AppData\Local\Potassium\` (runtime root) | 17,424 | ~1.75 GB total | Executor user data. Top dirs: `workspace\` 16,995 files / 764,273,167 B; `workspace_old_2026-10-08\` 416 files / 981,880,105 B; `autoexec_disabled\` 6 files / 5,667,066 B; `scripts\` 6 files / 5,774 B; `settings.json` (28 B) | NO |

The `.lnk` files inside the Potassium package (section 3) point at `%LOCALAPPDATA%\Potassium\autoexec`, `\scripts`, `\workspace`. The `AppData\Local\Potassium` tree is that runtime root. Its contents are user scripts and captured dumps from specific Roblox games (file names reference game titles and dump timestamps). Classified as private user data, not RE material. Contents were not read or recorded here.

### 2g. Sensitive items noted (contents not reproduced)

- `Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\user.bin` (155 B, f1c01f94962e5d1c): contains a JWT-shaped string (three base64url segments, HS256 header). Treat as a credential. Do not paste it into any doc.
- `Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\tabs.json` (397 B): two saved tabs contain `loadstring(game:HttpGet(...))` calls to third-party GitHub raw URLs. Script-loader payloads, not RE target.

---

## 3. Weird folder name `OpXOyuApWKTlFzrV`: analysis

Name: 16 characters. Character classes: 9 uppercase, 7 lowercase, 0 digits. No digits and mixed case.

### 3a. Encoding attempts (all run this session)

| Test | Result | Printable? |
|---|---|---|
| Base64 decode (16 chars = 12 bytes, no padding needed) | `3a 95 ce ca e0 29 58 a4 e5 17 3a d5` | No |
| Base32 decode, case-insensitive (16 chars = 10 bytes) | `73 ee ec 50 0f b2 a6 b2 e6 35` | No |
| Base64 url-safe decode | same 12 bytes as above | No |
| Hex | not hex (non-hex letters K, O, T, V, W, X, l, p, r, u, y, z present) | — |
| ROT13 | `BcKBlhNcJXGySmeI` | No (not a word) |
| Caesar +5 (A to F, a to f) | `TuCTdzFuBPYqKewA` | No |
| Caesar -5 | `JkSJtpVkRFOgAumQ` | No |
| Reverse (computed by hand) | `VrzFlTKWpAuyOXpO` | No |

Caesar +5 is a real Potassium convention, but it applies to RTTI type-descriptor names inside the binary (master-index lines 110-121 and 466-474, F189/F202). It is not an identifier convention and has no bearing on a folder name. The string decodes to nothing under any tested transform.

Probability note (arithmetic, not a test): a uniform random 16-character base-62 string has no digits with probability (52/62)^16, about 6%. This is weak evidence for a random generator. It is not proof.

### 3b. Where the name appears

Searched for the literal string `OpXOyuApWKTlFzrV` (grep -a, byte-level) inside:
- `Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe`: 0 hits
- `Downloads\OpXOyuApWKTlFzrV (1)\bin\Potassium.dll`: 0 hits
- `Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll`: 0 hits
- `Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Decompiler.exe`: 0 hits
- `bin\settings.json`, `bin\data.json`, `bin\user.bin`, `bin\tabs.json`, `autoexec.lnk`, `workspace.lnk`: 0 hits each
- `Downloads\OpXOyuApWKTlFzrV.zip` and `(1).zip`: 0 hits each (compressed, so this is weak for zips; see 3c)
- `AppData\Roaming\com.pot.potassium-tauri\` and `AppData\Local\com.pot.potassium-tauri\`: 0 hits (`grep -rl`)

Result: the name is not embedded in any binary, config, or shortcut in the package. Zip contents are compressed, so this check does not rule the name out of the zip container itself. The zip filename is the only place it appears in cleartext.

### 3c. Zip and folder relationship

- Both zips are named `OpXOyuApWKTlFzrV.zip` (Nov 21) and `OpXOyuApWKTlFzrV (1).zip` (Nov 29). The `(1)` suffix is the standard browser duplicate-download suffix.
- Both zips have identical bytes (SHA256-16 e6a9612ab42a8c78). Two downloads 8 days apart produced the same name. So the name does not change per download.
- Neither zip has a top-level folder entry. Every member is at root level. The extraction folder was therefore created by the user (or the extractor) from the zip stem, not by the installer.
- The `(1)` folder timestamp (2026-11-29 08:41) matches the `(1).zip` timestamp (08:40). The Build A folder (2026-11-12 contents) predates the Nov-21 zip. Not verified: how Build A was extracted. The Downloads top level has no Nov-12 Potassium archive (`ls Downloads/*.zip` shows only the Nov-21 and Nov-29 copies, plus unrelated zips), so Build A's source archive is not on disk.

### 3d. Inside the install

- The `.lnk` shortcuts inside the package target `%LOCALAPPDATA%\Potassium\autoexec`, `\scripts`, `\workspace`. The runtime data folder is the fixed name `Potassium`. Nothing in the shortcuts references `OpXOyuApWKTlFzrV`.
- The shortcuts record a packaging environment: volume/target paths under `C:\Users\Admin\AppData\Local\Potassium\` and machine name `desktop-op03he5`. These were baked when the package was built, on a machine where the user account was `Admin`. This is the build host, not the owner's account (`dasti`).
- Build A folder has `Potassium.exe.WebView2\` runtime data, with timestamps from July 2026 (`Local State` 2026-07-30 22:28, `History` 2026-07-30 20:09). That data dir is named after the exe, so an exe named `Potassium.exe` ran from this folder. The exe is absent now. Build A was executed and the exe was later removed.

### 3e. Verdict

OpXOyuApWKTlFzrV is a static distribution-archive identifier. It is the filename stem of the download zip. It is not embedded in the package contents, and it is not generated by the installer (the package contains no folder with this name, and the installer's runtime data folder is the fixed name `Potassium`).

It is not evidence of per-install or per-user derivation: the same name appeared on two downloads 8 days apart, under the same account. Two samples on one account cannot separate "static per release" from "derived from the account". Neither is it a base64 or hex encoding of anything printable.

Not determinable offline: whether the download host generated the name per release, or derived it from something server-side. Would need the download URL or the host's response headers to settle.

### 3f. What the installer names these folders

Answer: the installer does not name them. The package has no install step that creates `OpXOyuApWKTlFzrV`. The name comes from the download zip stem and the user's extraction. The fixed runtime folder name is `%LOCALAPPDATA%\Potassium` (from the three `.lnk` targets, section 3d).

No `install.log`, `.ini`, or `README` naming the folder was found in either copy or in the Potassium AppData tree. The `.json` files in the folder are `settings.json`, `data.json`, `tabs.json` (see section 2g). None of them mention the name.

---

## 4. Potassium material not yet merged into Potassium-RE

Items with 0 grep hits in `Desktop\Potassium-RE\` (not yet cited):
1. `Downloads\OpXOyuApWKTlFzrV.zip` and `(1).zip` (archives, e6a9612ab42a8c78). Build provenance evidence.
2. `Desktop\Velocity.exe` (36,201,921 B, 48f1689eb31a2ab4) and `Downloads\Velocity.zip` (d29751aeeb29b35b). Velocity is one of the golden four per CLAUDE.md, but Potassium-RE has no Velocity reference.
3. `AppData\Local\Madium\Bin\Madium.exe` (13,632,512 B, 4991360991af92f7). Installed Madium; the MEMORY reference (`Madium-Module.dll`) does not exist.
4. `AppData\Local\Potassium\` runtime root. Its 17,424 files are user workspace and game-dump data. The Potassium package's runtime folder (the `.lnk` targets) is the only part that is RE-relevant, and that is already covered by the shortcut content in section 3d.
5. `AppData\Local\Real\real-3.2.3\bin\real-mcp.exe`, `Spoofer.exe`, `Update.exe`, `setup.log`. Real side material not referenced by F20.

Already covered: Build A/B DLLs, outer EXE, Decompiler.exe, Potassium_launcher.exe copy, Real top-level and bin exes, `com.pot.potassium-tauri` store.

---

## 5. Corrections to record (not applied here)

These are stale references the owner should fix in the state docs. This sweep only reports them.

1. MEMORY `project_*` / offvault pointers: `Documents\CorvusArchive_offvault\...` does not exist. The real Potassium builds are at `Downloads\CorvusExec\OpXOyuApWKTlFzrV\` and `Downloads\OpXOyuApWKTlFzrV (1)\`.
2. `refs\_quorum-peek\v2-nov\Bin\Madium-Module.dll` does not exist. `refs\` has only `luau-master\` and `roblox-2c6fd5e09aaf4cfa\`. The `Madium.exe` in `AppData\Local\Madium\Bin\` is the installed binary.
3. Potassium-RE F232 (`injection-peb\_sources\2026-11-29-F232-injector-helper.md:71`) cites the offvault path for `Potassium.exe`. The correct path is `Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe`.
4. The MEMORY note on `root-cruft-2026-11-20\OpXOyuApWKTlFzrV\` refers to a path that is not on disk. Treat as gone.

---

## 6. Commands run (for reproduction)

- `Test-Path` on each brief path: section 1.
- `Get-ChildItem -LiteralPath 'C:\Users\dasti\Documents' -Force -EA 0`: `My Music`, `My Pictures`, `My Videos`, `desktop.ini` only.
- `Get-ChildItem -LiteralPath 'C:\Users\dasti\Downloads\CorvusExec' -Force`: includes `OpXOyuApWKTlFzrV` directory (dated 11/22/2026 10:35:48).
- `git -C Downloads\CorvusExec ls-files -- OpXOyuApWKTlFzrV`: 0 tracked files. `git status --porcelain -- OpXOyuApWKTlFzrV`: `?? OpXOyuApWKTlFzrV/`. The folder is untracked inside that checkout.
- `zipfile` listing of both Potassium zips (python -I): 7 entries each, no top-level folder.
- SHA256 first 16 hex digits via python `hashlib` on every file in section 2 (direct hash, plus the manifest).
- `grep -a -c OpXOyuApWKTlFzrV <file>` over the files in 3b.
- Grep over `Desktop\Potassium-RE` for coverage (`0 hits` column in section 2).

---

## 7. Open items

- Real `setup.log` (17,386 B, 2026-11-26) and Madium `flutter_windows.dll` not read. Not in scope.
- Download URL or host response headers are needed to decide per-release vs per-account derivation of the name (section 3e). Not available offline.
- Real top-level `Real.exe` (17.3 MB) vs `bin\Real.exe` (10.3 MB): two different binaries, not compared.
- `AppData\Roaming\Madium\` content not enumerated.
- The two `.lnk` packager-host strings (`C:\Users\Admin\...`, `desktop-op03he5`) are recorded as build-environment facts. No claim about who the packager is.
