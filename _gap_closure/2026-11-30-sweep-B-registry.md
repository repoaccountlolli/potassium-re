# Sweep B: Windows registry footprint of Potassium

Date: 2026-11-30. Host: Windows 11 Pro for Workstations 10.0.26300, user `dastian\dasti` (SID S-1-5-21-2186658682-2374517766-877721067-1001).
Method: read-only. `Test-Path`, `Get-Item`, `Get-ChildItem -Recurse -EA 0`, `Get-ItemProperty`, `reg query /f ... /s`, `Get-ScheduledTask`. No writes to registry, no process launched.
Every value below was produced by a command run in this fork. Nothing carried over from earlier sessions.

## Verdict

- **Autorun: NONE.** No Potassium value in HKCU/HKLM `Run`, `RunOnce` is empty in both hives, Startup folder listing empty.
- **Scheduled task: NONE.** 0 of 196 tasks match `potassium` in TaskName or TaskPath.
- **Service / driver: NONE.** 0 services match by name, DisplayName, or ImagePath. Only `Services` hit is a Firewall rule (see below).
- **CLSID / shell integration: NONE.** 0 CLSID default values match `potassium|opxoyu`. No `.potassium` file association.
- **Registry license / HWID / token / telemetry / update keys: NONE found.** `HKCU\Software\Potassium` and `HKLM\SOFTWARE\Potassium` do not exist. Potassium's own settings live on disk in `%LOCALAPPDATA%\Potassium\` (see section 6), not in the registry.
- **Only Potassium-attributable registry state:** two inbound Windows Firewall allow rules for `potassium.exe` (section 4). Everything else that names Potassium is Windows-written shell/compat bookkeeping recording that the exe was run from several paths.

## 1. Coverage (what was searched, what completed)

| # | Scope | Command | Result |
|---|---|---|---|
| 1 | HKCU:\Software\Potassium | Test-Path | MISSING |
| 2 | HKCU:\Software\Classes\.potassium, .pot, .luau | Test-Path | MISSING (all three). `.lua` exists, not Potassium-named, not dumped |
| 3 | HKCU Run | Get-Item + Get-ItemProperty | 5 values, no Potassium |
| 4 | HKCU RunOnce | Get-Item | 0 values |
| 5 | HKLM:\SOFTWARE\Potassium, HKLM:\SOFTWARE\WOW6432Node\Potassium | Test-Path | MISSING (both) |
| 6 | HKLM Run | Get-Item + Get-ItemProperty | 2 values, no Potassium |
| 6b | HKLM RunOnce | Get-Item | 0 values (listed, empty) |
| 7 | HKLM Services | `Get-ChildItem Services` name match `potassium\|kprocess\|kph\|xeno\|opx\|corvus` | 0 hits |
| 7b | HKLM Services | DisplayName + ImagePath match `potassium` | 0 hits |
| 7c | HKLM Services | `reg query HKLM\SYSTEM\CurrentControlSet\Services /f potassium /s` (1.5 s, exit 0) | 2 matches, both in `SharedAccess\...\FirewallRules` (section 4) |
| 8 | HKCU:\Software top-level names `com.* / potassium / tauri` | Get-ChildItem | only `com.cloudflare`. No `com.tauri*`, no `com.potassium*` |
| 8b | HKLM:\SOFTWARE top-level names `potassium / opxoyu / tauri / com.` | Get-ChildItem | 0 hits |
| 9 | CLSID default values, HKCU\Software\Classes\CLSID and HKLM\SOFTWARE\Classes\CLSID, match `potassium\|opxoyu` | Get-ChildItem + Get-ItemProperty | 0 hits |
| 10 | Scheduled tasks, TaskName/TaskPath match `potassium` | Get-ScheduledTask | 0 hits, 196 tasks total on host |
| 11a | `reg query HKCU /f potassium /s` | completed, 29.7 s, exit 0 | 21 matches (section 3) |
| 11b | `reg query HKLM /f potassium /s` | did NOT complete. Background process ran >7 min and was killed | NO RESULT |
| 11c | `reg query HKLM\SOFTWARE /f potassium /s` | completed, 180.4 s, exit 1 | 0 matches |
| 11d | `reg query HKLM\SYSTEM\CurrentControlSet\Services /f potassium /s` | completed, 1.5 s, exit 0 | 2 matches (firewall) |
| 12 | `reg query HKCU /f OpXOyuApWKTlFzrV /s` | completed, exit 0 | 19 matches (subset of 21, section 3) |
| 12b | `reg query HKLM /f OpXOyuApWKTlFzrV /s` | did NOT complete (killed) | NO RESULT |
| 12c | `reg query HKLM\SOFTWARE /f OpXOyuApWKTlFzrV /s` | killed mid-run | NO RESULT |
| 13 | HKCU:\Software\OpXOyuApWKTlFzrV, HKCU:\Software\Classes\OpXOyuApWKTlFzrV | Test-Path | MISSING (both) |
| 14 | HKCU:\Software\Classes\Local Settings\Software\Potassium | Test-Path | MISSING |
| 15 | Uninstall (HKCU, HKLM, HKLM WOW6432Node) DisplayName match `potassium` | Get-ChildItem | 0 hits. Potassium is not registered as an installed program |
| 16 | BAM UserSettings (HKLM\SYSTEM\...\bam\State\UserSettings) property name match `potassium\|opxoyu` | Get-ItemProperty | 0 hits |
| 17 | HKU hive children | Get-ChildItem Registry::HKEY_USERS | `.DEFAULT`, `S-1-5-18`, user SID + `_Classes`. Only the current user's SID was searched (equivalent to HKCU) |

Gaps: the full `HKLM /f` searches (11b, 12b) and the `HKLM\SOFTWARE` OpXOyu search (12c) did not finish. Their results are unknown. The `HKLM\SOFTWARE` potassium search (11c) did finish with 0 matches, so HKLM\SOFTWARE is covered for the name `potassium`, but not for `OpXOyuApWKTlFzrV`. Other HKLM subtrees (`HKLM\HARDWARE`, `HKLM\SAM`) were not searched.

## 2. Autostart and startup surfaces (full dump)

HKCU `...\CurrentVersion\Run` (`reg`-equivalent via Get-ItemProperty, all 5 values):

| Name | Data |
|---|---|
| RobloxPlayerBeta | `"C:\Users\dasti\AppData\Local\Roblox\Versions\version-2c6fd5e09aaf4cfa\RobloxPlayerBeta.exe" --launch-to-tray` |
| OneDrive | `"C:\Users\dasti\AppData\Local\Microsoft\OneDrive\OneDrive.exe" /background` |
| Microsoft.Lists | `C:\Users\dasti\AppData\Local\Microsoft\OneDrive\26.212.1029.0006\OneDrive.Sync.Service.exe` |
| Opera Browser Assistant | `"C:\Users\dasti\AppData\Local\Programs\Opera\assistant\browser_assistant.exe" --autostart` |
| MicrosoftEdgeAutoLaunch_2ADAF3D66A5BE59F0CFEBFC2B75EED8E | `"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" --no-startup-window --win-session-start` |

HKLM `...\CurrentVersion\Run` (2 values):

| Name | Data |
|---|---|
| SecurityHealth | `C:\WINDOWS\system32\SecurityHealthSystray.exe` |
| CloudflareWARP | `C:\Program Files\Cloudflare\Cloudflare WARP\Cloudflare WARP.exe` |

HKCU and HKLM `RunOnce`: no values. Startup folder `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup`: no entries.

Verdict: none of these reference Potassium. The `RobloxPlayerBeta` autostart is Roblox's own tray launcher, unrelated to Potassium.

## 3. Potassium-named values in HKCU (complete, 21 matches from `reg query HKCU /f potassium /s`)

`reg query` matched on value data as well as key names. Classification key: W = Windows-written shell or compat store, B = browser-side, U = unknown, UI = UI/preference.

### 3a. `HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache` (5 values, REG_SZ). Class: W

| Value name | Data |
|---|---|
| `C:\Users\dasti\Desktop\OpXOyuApWKTlFzrV\Potassium.exe.FriendlyAppName` | `Potassium` |
| `C:\Users\dasti\Desktop\OpXOyuApWKTlFzrV\Potassium.exe.ApplicationCompany` | `Potassium` |
| `C:\Users\dasti\Desktop\OpXOyuApWKTlFzrV\bin\Potassium.exe.FriendlyAppName` | `Potassium` |
| `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe.FriendlyAppName` | `Potassium` |
| `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe.ApplicationCompany` | `pot` |

Note: the Downloads copy reports `ApplicationCompany = pot` (truncated), the Desktop copy reports `Potassium`. Two different exe builds or two different version resources. Classification follows the data as written.

### 3b. `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\AppLaunch` (4 DWORD). Class: W

| Path | Count |
|---|---|
| `C:\Users\dasti\Desktop\OpXOyuApWKTlFzrV\Potassium.exe` | 0xab (171) |
| `C:\Users\dasti\Desktop\CorvusExec\OpXOyuApWKTlFzrV\Potassium.exe` | 0x4 (4) |
| `C:\Users\dasti\Documents\CorvusArchive_offvault\root-cruft-2026-11-20\OpXOyuApWKTlFzrV\Potassium.exe` | 0x2 (2) |
| `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe` | 0x1 (1) |

### 3c. `...\FeatureUsage\AppSwitched` (4 DWORD). Class: W

| Path | Count |
|---|---|
| `C:\Users\dasti\Desktop\OpXOyuApWKTlFzrV\Potassium.exe` | 0x9b (155) |
| `C:\Users\dasti\Desktop\OpXOyuApWKTlFzrV\bin\Potassium.exe` | 0x1 (1) |
| `C:\Users\dasti\Desktop\CorvusExec\OpXOyuApWKTlFzrV\Potassium.exe` | 0x3 (3) |
| `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe` | 0x9 (9) |

### 3d. `...\FeatureUsage\ShowJumpView` (2 DWORD). Class: W

| Path | Count |
|---|---|
| `C:\Users\dasti\Desktop\OpXOyuApWKTlFzrV\Potassium.exe` | 0x11 (17) |
| `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe` | 0x1 (1) |

### 3e. `HKCU\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store` (4 REG_BINARY). Class: W

Binary values, hashed per the required format. Hash = SHA-256 of the value bytes, computed in this fork.

| Path | Length (bytes) | SHA-256 | First 32 bytes (hex) |
|---|---|---|---|
| `C:\Users\dasti\Desktop\OpXOyuApWKTlFzrV\Potassium.exe` | 132 | `9f393b567bb37395d853534ba7a81fc2333633c50445411fd9853428ab29f56a` | `5341435001000000000000000700000028000000005AB2010000000001000000` |
| `C:\Users\dasti\Desktop\CorvusExec\OpXOyuApWKTlFzrV\Potassium.exe` | 132 | `b7e7269583935680bfcec1f735ad955dee3f195afe2c05374006de4236c97a2a` | `5341435001000000000000000700000028000000005AB2010000000001000000` |
| `C:\Users\dasti\Documents\CorvusArchive_offvault\root-cruft-2026-11-20\OpXOyuApWKTlFzrV\Potassium.exe` | 60 | `daa2baa985e844a64bf4ed275ca0546b8284dac6a367e794e2fb7d7ee1f7dcec` | `5341435001000000000000000700000028000000005AB2010000000001000000` |
| `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe` | 108 | `01d2ba0ba694f078b2f2aa1639452b838028f0d1fffe6e5e42c21e1c9aa3b29e` | `534143500100000000000000070000002800000000EAB2010000000001000000` |

The first 4 bytes are `53 41 43 50` ("SACP"), the standard AppCompat store header written by Windows. These entries are compat-assistant records. Potassium does not write them. Not a license blob, not a crypto-key blob.

### 3f. `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU` (1 value). Class: UI

| Name | Data |
|---|---|
| `h` | `%localappdata%\Potassium\Workspace\1` |

This is the Win+R history. The user typed that path. It proves `%LOCALAPPDATA%\Potassium\Workspace` is a real folder path the user worked with. It is not a Potassium write.

### 3g. `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs` (1 key). Class: B

Key name: `.com/search?q=potassium+executor&form=WSBEDG&qs=AS&cvid=...&pq=potassium&cc=US&setlang=en-US&nclid=...&ts=...`

This is an Explorer RecentDocs entry written by Edge's search handoff. It records a web search for "potassium executor". It is browser telemetry. Potassium is not the writer.

## 4. Firewall rules (Potassium-attributable)

Source: `HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules` (reg query match 11d).

| Rule | Data |
|---|---|
| `TCP Query User{83093BBE-51FE-4937-BF1D-4519390FC2A3}C:\users\dasti\desktop\opxoyuapwktlfzrv\potassium.exe` | `v2.10\|Action=Allow\|Active=TRUE\|Dir=In\|Protocol=6\|Profile=Public\|App=C:\users\dasti\desktop\opxoyuapwktlfzrv\potassium.exe\|Name=potassium.exe\|Desc=potassium.exe\|Defer=User\|` |
| `UDP Query User{E5DFBB99-2E17-4281-B250-56AE376D8964}C:\users\dasti\desktop\opxoyuapwktlfzrv\potassium.exe` | `v2.10\|Action=Allow\|Active=TRUE\|Dir=In\|Protocol=17\|Profile=Public\|App=C:\users\dasti\desktop\opxoyuapwktlfzrv\potassium.exe\|Name=potassium.exe\|Desc=potassium.exe\|Defer=User\|` |

Class: network permission. Both rules allow inbound TCP and UDP for the Desktop copy of `potassium.exe`, on the Public profile, with no port restriction (no `LPort=` field). Creation path NOT verified in this sweep (usually the first-run firewall prompt, not checked). The rule data means the Desktop exe is allowed inbound on any port. Its Desktop path is the one under `OpXOyuApWKTlFzrV`. Other copies (CorvusExec, Downloads, offvault) have no rule.

## 5. Potassium name hits that were NOT found

- No `HKCU\Software\Potassium`, no `HKLM\SOFTWARE\Potassium`, no `WOW6432Node\Potassium`.
- No `HKCU\Software\OpXOyuApWKTlFzrV`, no `HKCU\Software\Classes\OpXOyuApWKTlFzrV`.
- No `com.tauri*`, no `com.potassium*` under HKCU\Software.
- No service, no scheduled task, no CLSID, no uninstall entry, no BAM entry naming Potassium.
- No license / HWID / token / update-cache / telemetry-opt-in key found. No registry value holds a binary blob over 1 KB matching the naming.

## 6. Pointer outside the registry (not read, listed for the next sweep)

Registry sweep found no config store, so the next place to look is the file tree. Listed here with `Get-ChildItem -Force` only. Contents NOT read in this sweep.

`%LOCALAPPDATA%\Potassium\` (exists):
- `settings.json` (28 bytes)
- directories: `autoexec`, `autoexec_disabled`, `scripts`, `workspace`, `workspace_old_2026-10-08`

That is where Potassium keeps its own settings. Read `settings.json` in a file-sweep fork, not here.

## 7. Classification summary

| Class | Count | Items |
|---|---|---|
| license | 0 | none |
| HWID | 0 | none |
| autorun | 0 | none |
| update-cache | 0 | none |
| UI-pref | 1 | RunMRU `h` (Win+R history path) |
| telemetry | 1 | RecentDocs search URL (browser-side, not Potassium) |
| Windows-written shell/compat | 17 | MuiCache x5, FeatureUsage x10, AppCompat x4 (per-path bookkeeping; all record that Windows saw the exe) |
| network permission | 2 | Firewall TCP + UDP allow for Desktop `potassium.exe` |
| unknown | 0 | none |

## 8. CLSIDs and shell integrations

None. No CLSID default value matched. No `.potassium` file association. No context-menu or shell-extension entry naming Potassium.

## 9. Open items

1. `reg query HKLM /f potassium /s` full run never completed (killed at >7 min). `HKLM\SOFTWARE` and `HKLM\SYSTEM\...\Services` are covered. Other HKLM subtrees are not.
2. `reg query HKLM /f OpXOyuApWKTlFzrV /s` and the `HKLM\SOFTWARE` OpXOyu variant did not complete. HKLM OpXOyu hits are unknown.
3. HKU: only the current SID was searched.
4. `%LOCALAPPDATA%\Potassium\settings.json` contents not read. Do this in a file-sweep fork, not here.
5. Firewall rules name the Desktop copy only. The Downloads, CorvusExec and offvault copies have no rule in this hive (their inbound behaviour not tested).
