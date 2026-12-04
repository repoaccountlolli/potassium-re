# Sweep A: Potassium filesystem inventory (2026-11-30)

Scope: every path below comes from a `Get-ChildItem` / `[IO.Directory]::EnumerateFiles` run in this fork. Full per-file record (18,253 rows: path, bytes, sha256 first 16 hex, mtime) is in `C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\sweepA_manifest.csv`. This page carries the summary, the key files, and decoded configs.

Classification keys: `bin` = binary, `txt` = text-config/plain text, `json` = json, `lua`/`luau` = script, `sqlite/leveldb` = db, `log` = log, `lnk` = Windows shortcut, `zip` = archive, `unknown` = not classified.

## 1. Location map

| Location | Exists | Files | Bytes | Last write | Notes |
|---|---|---|---|---|---|
| `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\` | yes | 9 | 42,610,478 | 2026-11-29 08:41 | extracted install, newest |
| `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\` | yes | 352 | ~90.9 M (bin 17,799,495 + WebView2 72,201,276 + top-level) | 2026-11-16 18:47 | older extracted install + WebView2 profile |
| `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV\` | no | - | - | - | only the zip exists (see section 5) |
| `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1).zip` | yes | 1 | 13,877,766 | 2026-11-29 08:40:45 | sha `E6A9612AB42A8C78` |
| `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV.zip` | yes | 1 | 13,877,766 | 2026-11-21 16:02:02 | sha `E6A9612AB42A8C78` (same bytes as above) |
| `C:\Users\dasti\AppData\Local\Potassium\` | yes | 17,424 | 1,751,826,140 | 2026-11-29 12:31 | runtime data: workspace, scripts, autoexec |
| `C:\Users\dasti\AppData\Local\com.pot.potassium-tauri\` | yes | 461 | 135,305,942 | 2026-11-29 14:10 | Tauri/WebView2 profile (`EBWebView`) |
| `C:\Users\dasti\AppData\Roaming\com.pot.potassium-tauri\` | yes | 2 | 227 | 2026-11-29 08:41 | `mcp-token`, `user.bin` (section 4) |
| `C:\Users\dasti\AppData\Roaming\Potassium` | no | - | - | - | - |
| `C:\Users\dasti\AppData\LocalLow\Potassium` | no | - | - | - | - |
| `C:\ProgramData\Potassium` | no (access denied on `C:\ProgramData` enumeration) | - | - | - | - |
| `C:\Users\dasti\AppData\Local\Temp\potassium*`, `OpXOyuApWKTlFzrV*` | yes (3 files) | 3 | 28,503,874 | 2026-11-29 21:59 to 2026-11-30 03:04 | section 6 |
| `C:\Users\dasti\Desktop\`, `C:\Users\dasti\Documents\` (name scan) | Desktop yes, Documents partial (access denied) | - | - | - | Desktop hits are the project RE folders only, not Potassium data |

Tauri standard dir names: `com.pot.potassium-tauri` (identifier, Local + Roaming). No `com.potassium*` dirs exist. The product name "Potassium" comes from the exe version-info (`ProductName=Potassium`, `CompanyName=pot`, `FileVersion=1.8.0`).

## 2. Runtime data: `C:\Users\dasti\AppData\Local\Potassium\`

### 2.1 Top level
- `settings.json` (28 B, txt, 2026-07-16 21:43, sha `3516F7951DC4AB55`). Decoded:
  ```
  {
      "menu_keybind": 45
  }
  ```
- `autoexec\` (dir, **0 files**, 2026-10-19).
- `autoexec_disabled\` (dir, 6 files, 5,667,066 B, 2026-10-14). Disabled autoexec scripts:
  - `corvus_dumper.lua` 752 B, lua, sha `1294687EEEC3D020`, 2026-10-06
  - `corvus_local.lua` 246 B, lua, sha `077F8D3693D494FC`, 2026-10-10. Decoded: a `task.spawn` wrapper that calls `loadstring(readfile("Corvus/LocalLoader.lua"))()` under pcall after `game:IsLoaded()` and a 3 s wait.
  - `corvus_tour.lua` 366 B, lua, sha `FEE3A65DC2683774`, 2026-10-06
  - `Untitled_1_3687_20261012.luau` 1,984,928 B, luau, sha `D7FAD9A6E3CE7148`, 2026-10-12
  - `Untitled_1_buildC_2026-10-10.luau.bak` 1,821,242 B, bak, sha `AB0BC8A17A0E5DA5`, 2026-10-10
  - `Untitled_1_buildE_2026-10-11.luau.bak` 1,859,532 B, bak, sha `44CDC80E5FBD144F`, 2026-10-10
- `scripts\` (dir, 6 files, 5,774 B, 2026-11-01). Saved scripts:
  - `Ajjans.luau` 107 B, sha `20967ED8DB78D375`, 2026-10-25
  - `Corvus.luau` 103 B, sha `9963922BFD6A9DD6`, 2026-10-23. Decoded: `loadstring(game:HttpGet("https://raw.githubusercontent.com/vaensigma/Corvus/refs/heads/main/Loader"))()`
  - `IY.luau` 98 B, sha `0D4C6CA6F3D473C9`, 2026-09-20
  - `Ouroboros.luau` 470 B, sha `9854E8628A4899A5`, 2026-10-23
  - `Untitled_1.luau` 56 B, sha `9920BC4ED82B0886`, 2026-11-01
  - `Untitled_2.luau` 4,940 B, sha `55257B6D67488272`, 2026-10-31
- `workspace\` (dir, **16,995 files, 764,273,167 B**, 2026-11-29 12:31). Breakdown by extension: lua 8,531 / bin 8,107 / txt 168 / png 76 / json 63 / ttf 9 / wav 8 / tsv 8 / rbxlx 7 / dat 3 / font 3 / rfld 2 / log 2 / jpg 2 / ver 2 / iy 1 / b 1.
  - `workspace\Corvus\` (110 files, 2026-11-12). Contains `settings.json`, `key.txt`, `IS_session_*.json`, `preview_key.lua`, and `_owner_config_backup_2026-10-11\`.
  - Per-game subfolders (`Corvus_bc_*`, `corvus_dump\`, `DeepFishing`, `Rayfield`, `Obsidian`, `Linoria*`, `WindUI`, `Oasis*`, and others). Contents are script/remote dumps and `.rbxlx` place exports (7 files, 450,275,502 B total). These are user data produced by script runs.
  - Loose `.json`/`.txt`/`.lua` config/log files in root, including the decoded set in 2.2.
- `workspace_old_2026-10-08\` (dir, **416 files, 981,880,105 B**, 2026-10-08). Earlier snapshot of the workspace. Same shape, not individually enumerated here (full list in the CSV).

Sub-totals check: 17,424 files under `Local\Potassium` = 1 (settings) + 6 (autoexec_disabled) + 6 (scripts) + 16,995 (workspace) + 416 (workspace_old).

### 2.2 Decoded config/text files in `workspace\` (all < 256 KB; long token-like strings redacted)
| Path | Bytes | Class | sha16 | Content |
|---|---|---|---|---|
| `workspace\Corvus\settings.json` | 395 | json | `049919EE87B80935` | UI prefs: `{"FocusBlur":true,"IslandX":368,...,"Theme":"Corvus Silver","MenuKeybind":"Z",...}` |
| `workspace\Corvus\_owner_config_backup_2026-10-11\settings.json` | 42 | json | - | `{"MenuKeybind":"Z","DiscordAskAgain":true}` |
| `workspace\Corvus\key.txt` | 11 | txt | `26CA45D73CCCEF32` | 11-byte text label file. **Content withheld in this report** (labelled "key"). Read it at the path if needed. |
| `workspace\Corvus\IS_session_11104009992.json` | 108 | json | `D0DE615457188D92` | `{"portals":0,"kills":0,"claims":0,"runTimes":[],"start":1794436056,"bosses":0,"runs":0,"savedAt":1794439438}` (per-session counters, Unix times) |
| `workspace\MLHub.json` | 654 | json | `04DD418EF8EEB4DA` | Feature-toggle config: keys AutoFlip, AutoCodes, SnipeMaxPrice=30000, FlipMinProfit=250, FPSCap=0, etc. (values as written by the hub UI) |
| `workspace\MLHub_codes_11104009992.json` | 110 | json | `E663F28D7CCF8993` | `{"newupdatewhodis":"invalid","delaylegends":"invalid","paintshopupdate":"redeemed","nextupdatehype":"invalid"}` |
| `workspace\MLHub_flip_11104009992.json` | 11 | json | `13CB0A1C56F612D2` | `{"cars":[]}` |
| `workspace\IY_FE.iy` | 813 | txt | `E75ACCFB16C1454E` | Infinite Yield-style GUI config: prefix `;`, two keybinds, theme shades |
| `workspace\Cobalt\Settings.json` | 2 | json | - | `{}` |
| `workspace\dump_hop.json` | 2 | json | - | `[]` |
| `workspace\redz library V5.json` | 49 | json | - | `{"UISize":[550,380],"Theme":"Dark","TabSize":160}` |
| `workspace\StizzyyyUI.json` | 36 | json | - | `{"glass":20,"preset":"Claude Glass"}` |
| `workspace\corvus_probe.txt` | 50 | txt | - | one pipe-delimited probe record (game id, user, resolution, unix time) |
| `workspace\Corvus_GB_*_log.txt` | 145 | log | - | BOOT line: `executor Potassium v2.6.0` (see section 7, version conflict) |

### 2.3 Remaining counts in `Local\Potassium\workspace`
`.lua` 8,531 and `.bin` 8,107 dominate. `.bin` total 66,732,369 B across all trees in the CSV. These are per-dump data blobs and are not individually decoded (binary, hash + size only; see CSV).

## 3. Installer / extracted install

### 3.1 Newest: `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\`
| File | Bytes | Class | sha16 | mtime |
|---|---|---|---|---|
| `Potassium.exe` | 28,502,528 | bin (PE) | `F598BB944F5B8317` | 2026-11-29 08:41:04 |
| `bin\Potassium.dll` | 10,582,016 | bin | `2F7E7A1CA9642AAB` | 2026-11-29 08:41:31 |
| `bin\Decompiler.exe` | 2,788,352 | bin | `EB9CDC2394B3A807` | 2026-11-29 08:41:32 |
| `msvcp140.dll` | 557,728 | bin | `0F885B509A685D2B` | 2026-11-29 08:41:04 |
| `vcruntime140.dll` | 124,544 | bin | `D5E4D9A3E835FA67` | 2026-11-29 08:41:04 |
| `vcruntime140_1.dll` | 49,792 | bin | `1F2D41C4AA5DB0BC` | 2026-11-29 08:41:04 |
| `autoexec.lnk` | 1,840 | lnk | `006D6168D27C62C3` | 2026-11-29 08:41:04 |
| `scripts.lnk` | 1,833 | lnk | - | 2026-11-29 08:41:04 |
| `workspace.lnk` | 1,845 | lnk | - | 2026-11-29 08:41:04 |

Shortcut targets (read via WScript.Shell): `autoexec.lnk` -> `C:\Users\dasti\AppData\Local\Potassium\autoexec`; `scripts.lnk` -> `...\Local\Potassium\scripts`; `workspace.lnk` -> `...\Local\Potassium\workspace`.

Version info: `Potassium.exe` ProductName `Potassium`, CompanyName `pot`, FileVersion `1.8.0`. `bin\Potassium.dll` and `bin\Decompiler.exe` have empty version-info.

### 3.2 Older: `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\`
- No `Potassium.exe` at this level (only in the zip).
- Same `msvcp140.dll` (`0F885B509A685D2B`), `vcruntime140.dll` (`D5E4D9A3E835FA67`), `vcruntime140_1.dll` (`1F2D41C4AA5DB0BC`), `bin\Decompiler.exe` (`EB9CDC2394B3A807`) as section 3.1.
- `bin\Potassium.dll` 10,548,736 B, sha `E3A333838DAA64D2`, 2026-11-12 18:26:13. **Differs from 3.1**: size diff 10,582,016 - 10,548,736 = **33,280 B** (about 33 KB). MEMORY.md names this as the "Build A vs B 33 KB diff" (gap-list item 4); that gap-list text was not re-read in this sweep.
- `WebView2Loader.dll` 159,816 B, sha `4CD3FFD5F5212243`, 2026-07-16.
- `bin\settings.json` 317 B, txt, sha `8A50F95D8C903EA8`, 2026-07-30. Decoded: JSON of UI toggles (`MiniMap`:false, `SmoothCursor`:true, `AutoAttach`:true, `RakNet`:true, `Console`:false, `ClearOnTp`:false, etc.).
- `bin\` 46 files total 17,799,495 B. `scripts\` dir is empty. `Potassium.exe.WebView2\` (299 files, 72,201,276 B) is a Chromium profile, section 5.

### 3.3 Zip archives
- `OpXOyuApWKTlFzrV.zip` and `OpXOyuApWKTlFzrV (1).zip`: identical bytes (sha16 `E6A9612AB42A8C78`, 13,877,766 B). Entry list (from `System.IO.Compression.ZipFile`, no extraction): `autoexec.lnk`, `msvcp140.dll`, `Potassium.exe` (28,502,528 B), `scripts.lnk`, `vcruntime140.dll`, `vcruntime140_1.dll`, `workspace.lnk`. The zip's flat layout (no top folder) is why the folder name comes from the zip basename (section 5).
- The newer `(1)` zip carries the same 7 entries. Its inner `Potassium.exe` was not hashed separately. The extracted copy in 3.1 is hashed.

## 4. Tokens, license, identity, HWID files (path + evidence)

| Path | Bytes | Class | sha16 | mtime | Evidence |
|---|---|---|---|---|---|
| `C:\Users\dasti\AppData\Roaming\com.pot.potassium-tauri\mcp-token` | 43 | txt (token) | `9457FC345E22AB91` | 2026-08-24 21:19 | 43-char opaque string, no trailing newline. **Value withheld.** |
| `C:\Users\dasti\AppData\Roaming\com.pot.potassium-tauri\user.bin` | 184 | json (auth wrapper) | `7C403B261C17D2A8` | 2026-11-29 08:41 | JSON object with one key `jwt` holding a JWT string. JWT header decodes to `{"alg":"HS256"}`. Payload decodes to keys `id`, `iat`, `exp`. Signature segment (43 chars) and token value withheld. |

Decoded JWT timing (from payload only):
- `iat` 1795938091 = 2026-11-29 07:41:31 UTC
- `exp` 1796197291 = 2026-12-02 07:41:31 UTC (3-day window, matches `user.bin` mtime 08:41 local = 07:41 UTC)
- `id` = a 24-hex Mongo-style user id (value not reproduced here).

Other candidates, checked and cleared:
- `EBWebView\Default\Local Storage\leveldb\*.ldb` (5 files) and `*.log`: key-name scan for `licen*|hwid|token|machine_id|fingerprint|device_id` found **no** Potassium-authored keys. Only hit: `settings_diagnostic.log` containing `signin_scoped_device_id`, which is a Chromium preference name, not a Potassium HWID.
- `EBWebView\Default\Vpn Tokens`, `Network\Trust Tokens`, `Network\Cookies`, `Network\Device Bound Sessions`: standard Chromium stores (2026-08-24). Not Potassium-specific; contents not decoded.
- No dedicated `hwid*`, `license*`, `*.lic`, or `machine*` file exists in any Potassium location (name scan over Local, Roaming, LocalLow, Downloads, Temp, Desktop).

## 5. The "OpXOyuApWKTlFzrV" folder name

Decode:
- `[Convert]::FromBase64String("OpXOyuApWKTlFzrV")` succeeds (16 chars, valid base64, no padding needed).
- Decoded 12 bytes: `3a 95 ce ca e0 29 58 a4 e5 17 3a d5`.
- No printable ASCII, no UTF-16 text. Reads as random bytes.

Repetition across the filesystem (filename scan over Desktop, Documents, Downloads, Roaming, LocalLow, Local\Temp, Local\Programs, ProgramData, plus the Local/Roaming/LocalLow roots):
- `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1).zip`
- `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV.zip`
- `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\`
- `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\`
- `C:\Users\dasti\AppData\Roaming\Microsoft\Windows\Recent\OpXOyuApWKTlFzrV (1).zip.lnk` (last written 2026-11-29 08:40:46)

No match inside `Local\Potassium`, `com.pot.potassium-tauri`, or `Local\Temp`. The name is not used as a runtime or config key. Filename matching only; file contents were not grepped for the string.

Verdict: the name is the zip basename. Its 12 decoded bytes are not text. The most likely origin is a download-generated random tag for the package. That is a judgment from the evidence above, not a verified fact. Its meaning is **not verified**; nothing on disk states what it is.

Parent of the folder (`Downloads\`): sits beside `CorvusExec\` (user's project-staging folder), the two `OpXOyu` zips, and unrelated installers (`Antigravity-x64.exe`, `OpenCode-*.exe`, `Velocity.zip`, `ZappCode-*.apk`, `WEAO-LIVE-WindowsPlayer-version-2c6fd5e09aaf4cfa.zip`). No Potassium-specific sibling file.

## 6. Temp artifacts (`C:\Users\dasti\AppData\Local\Temp\`)
- `potassium-mapping-xor.txt` 1,296 B, txt, sha `97BDE3B88950292B`, 2026-11-29 20:50. Decoded: a list of API names with XOR-encoded byte strings (e.g. `NtMapViewOfSection` -> `8A B0 89 ...`, `VirtualAlloc` -> `92 AD B6 ...`). **Analysis scratch from this RE effort, not a Potassium artifact.**
- `potassium_exe_strings.txt` 50 B, txt, sha `D15ABCA7F4D9E154`, 2026-11-30 03:04. Content: `strings: command not found` (failed shell output). **Analysis scratch, not Potassium.**
- `Potassium_launcher.exe` 28,502,528 B, bin, sha `F598BB944F5B8317`, 2026-11-29 21:59. **Byte-identical (same sha16) to `Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe`.** Copy made during RE, not installed by Potassium.
- Not in this manifest but listed by an earlier `Get-ChildItem`: `scratchpad\Potassium_launcher.exe` (28,502,528 B, 2026-11-29 22:37). Same size as the copy above; not hashed here.
- `scratchpad\*.py` and `*.json` from earlier sessions: RE helper scripts, not Potassium output.

Access-denied subtrees (scan partial): `C:\Users\dasti\AppData\Local\Temp\` top-level recursion hit a permission error on at least one subfolder. `C:\Users\dasti\Documents\` and `C:\ProgramData\` also threw UnauthorizedAccessException. Nothing Potassium-named was seen in the readable parts.

## 7. Version and identity notes
- `Potassium.exe` file version `1.8.0` (version-info resource).
- Runtime log line `executor Potassium v2.6.0` in `workspace\Corvus_GB_*_log.txt`. **The two versions conflict**. The log line is written by the executor at boot, so it reflects the runtime's own string. Which one is current is **not verified**.
- Two `Potassium.dll` builds are on disk: `E3A333838DAA64D2` (10,548,736 B, 2026-11-12, in `Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin`) and `2F7E7A1CA9642AAB` (10,582,016 B, 2026-11-29, in `Downloads\OpXOyuApWKTlFzrV (1)\bin`).
- Zip `Potassium.exe` (in the zip, not the extracted copy) and the extracted copy: same size 28,502,528 B. Sha of the zip's inner entry not computed.

## 8. Tauri / WebView2 profile
- `C:\Users\dasti\AppData\Local\com.pot.potassium-tauri\EBWebView\` (461 files, 135,305,942 B). Chromium profile: `Default\Local Storage\leveldb` (5 `.ldb`, 1 `MANIFEST-000001`, `LOG`), `Default\settings_diagnostic.log` (461,683 B, 2026-11-29 14:10), `Default\favorites_diagnostic.log` (150,582 B), `Default\Network\*` (Cookies 20,480 B, Trust Tokens, Device Bound Sessions), `hyphen-data\120.0.6050.0\` (52 `.hyb` hyphenation dictionaries), `PKIMetadata`, `TrustTokenKeyCommitments`, `GPUPersistentCache`. All Chromium-standard.
- `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\Potassium.exe.WebView2\` (299 files, 72,201,276 B). Same Chromium structure. Created when the exe was first launched from that folder (the `.WebView2` folder is named after the exe).
- `Local Storage` values were **not decoded**. Key-name scan only (section 4).

## 9. Counts summary
- Enumerated: 18,254 files across Downloads (both OpX folders + zips), `Local\Potassium`, `Local\com.pot.potassium-tauri`, `Roaming\com.pot.potassium-tauri`, and the Temp hits in section 6.
- CSV data rows: 18,253. One row short of the enumeration count. Cause not identified; the CSV is complete for all readable paths I checked, but the one missing row is unexplained.
- Hashed: all rows. Files > 20 MB outside Downloads/Temp were hashed too (no skips recorded).
- Not individually listed in this md: `workspace\` (16,995 files) and `workspace_old_2026-10-08\` (416 files), and `EBWebView\` (461), `Potassium.exe.WebView2\` (299). Full per-file entries are in the CSV.

## 10. Gaps / not done
- Not done: `Documents\` and `ProgramData\` full recursion (access denied); the Temp subtree that denied access.
- Content of `workspace\Corvus\key.txt` and `mcp-token` / JWT signature: **withheld** on purpose (credentials). Read them at the paths above if needed.
- `Local Storage` values, `Vpn Tokens`, `Trust Tokens`: key-name scan only.
- Inner zip entry hashes for the `(1)` zip not computed.
- The `OpX` name was matched on filenames, not file contents.
- Potassium version conflict (1.8.0 vs v2.6.0 in runtime log) unresolved.
