# R3-09 — Potassium WebView2 profile enumeration

Date: 2026-12-01. Method: read-only enumeration. SQLite stores were copied to the scratchpad and opened `mode=ro`. Nothing was uploaded or hashed externally. Token-shaped values were not printed. Cookie, login, and web-data values were not read (counts only).

## 0. Scope and path check

| Path | Result |
|---|---|
| `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\Potassium.exe.WebView2\` | exists. Contains one child: `EBWebView\` (299 files, 72,201,276 B = 68.9 MiB). Matches round-1 Sweep A count. |
| `C:\Users\dasti\AppData\Local\Potassium\EBWebView\` | **does not exist** (`Test-Path` = False). |
| `C:\Users\dasti\AppData\Local\Potassium\` | exists. Top level only: `autoexec\`, `autoexec_disabled\`, `scripts\`, `workspace\` (mtime 11/29 12:31), `workspace_old_2026-10-08\`, `settings.json` (28 B). **No WebView2 / Edge / Cache / LevelDB dirs at this level.** Not walked deeper. |
| Other WebView2 cache dirs under `%LOCALAPPDATA%\Potassium\` | none found. |

Sibling items in `OpXOyuApWKTlFzrV\` (out of scope, not enumerated): `bin\` (mtime 11/30 08:57), `scripts\`, `msvcp140.dll`, `vcruntime140.dll`, `vcruntime140_1.dll`, `WebView2Loader.dll` (159,816 B, 7/16 21:43), and three `.lnk` files.

## 1. Directory tree and sizes (`EBWebView\`, 299 files)

Top-level children of `EBWebView\` with total bytes:

| Dir / file | Files | Bytes |
|---|---|---|
| `component_crx_cache\` | 10 | 22,199,531 |
| `WidevineCdm\4.10.3050.1\` | 5 | 22,700,342 |
| `Subresource Filter\` | 15 | 11,814,930 |
| `GrShaderCache\` | 11 | 4,897,156 |
| `Default\` | 166 | 3,916,041 |
| `Speech Recognition\1.15.0.1\` | 2 | 2,692,500 |
| `hyphen-data\120.0.6050.0\` | 54 | 1,769,902 |
| `ShaderCache\` | 5 | 557,424 |
| `PKIMetadata\46.0.0.0\` | 4 | 266,347 |
| `CertificateRevocation\6498.2025.9.4\` | 2 | 23,236 |
| `TrustTokenKeyCommitments\2026.3.23.1\` | 4 | 12,257 |
| `GPUPersistentCache\` | 3 | 16,488 |
| `AutoLaunchProtocolsComponent\` (1.0.0.10, 1.0.0.12) | 4 | 7,262 |
| `SmartScreen\RemoteData\` | 4 | 3,652 |
| `Crashpad\` | 4 | 308 |
| `OriginTrials\0.0.1.7\` | 1 | 43 |
| `extensions_crx_cache\` | 1 | 13 |
| `MEIPreload\`, `Trust Protection Lists\` | 0 | 0 |

Root-level files: `BrowserMetrics-spare.pma` (1,310,720 B, 7/30 18:47), `Local State` (13,025 B), `Last Version` (13 B), `Variations` (86 B).

Chromium/Edge version evidence, byte-cited from directory and key names (no values read): `hyphen-data\120.0.6050.0`, `PKIMetadata\46.0.0.0`, `Preferences` key names `feedback_rating_in_product_help_observed_session_time_key_150.0.4078.{65,83,99}`. The browser engine appears to be Edge/Chromium 150.x.

## 2. Default\ profile (166 files, 3,916,041 B)

Top-level Default files that matter (name, bytes, mtime):

- `Preferences` 10,148 B (7/30 22:28). Key list in section 6.
- `Secure Preferences` 9,764 B. Not read beyond existence.
- `History` 212,992 B + `History-journal` 8,720 B. See section 4.
- `Web Data` 221,184 B. See section 5.
- `Login Data` 43,008 B. See section 5.
- `Login Data For Account` 43,008 B.
- `Favicons` 20,480 B. See section 4.
- `Top Sites` 20,480 B. See section 4.
- `DIPS` 36,864 B + `DIPS-wal` 41,232 B.
- `BrowsingTopicsSiteData` 28,672 B. `BrowsingTopicsState` 649 B.
- `Network Action Predictor` 53,248 B.
- `ServerCertificate` 20,480 B. `SharedStorage` 4,096 B (no tables).
- `Vpn Tokens` 28,672 B.
- `DashTrackerDatabase` 10,240 B. `ExtensionActivityEdge` 32,768 B. `ExtensionActivityComp` 0 B.
- `favorites_diagnostic.log` 868 B (section 4).
- `LOCK` 0 B, `LOG` 0 B, `LOG.old` 0 B. `README` 182 B. `BookmarkMergedSurfaceOrdering` 6 B.

Subdirs under `Default\` with file counts and bytes:

| Subdir | Files | Bytes | Note |
|---|---|---|---|
| `GPUCache\` | 5 | 1,642,864 | GPU shader cache |
| `DawnGraphiteCache\`, `DawnWebGPUCache\` | 5 each | 557,424 each | |
| `Network\` | 12 | 114,841 | Cookies, Reporting and NEL, Trust Tokens, Device Bound Sessions, Network Persistent State |
| `Shared Dictionary\` | 4 | 45,128 | `db` 45,056 B |
| `shared_proto_db\` | 12 | 9,365 | |
| `Safe Browsing Network\` | 3 | 20,480 | |
| `EdgeJourneys\` | 2 | 114,688 | |
| `Sync Data\LevelDB\` | 6 | 850 | sync LevelDB, `000003.log` 65 B |
| `Local Storage\leveldb\` | 6 | 1,059 | see section 3 |
| `Session Storage\` | 5 | 444 | see section 3 |
| `Extension State\`, `Extension Rules\`, `Extension Scripts\` | 6, 5, 5 | 891, 414, 418 | LevelDB, no key content |
| `Code Cache\` | 4 | 144 | |
| `Site Characteristics Database\` | 6 | 873 | |
| `Feature Engagement Tracker\` | 6 | 0 | |
| zero-byte Edge stores (`AutofillAiModelCache`, `AutofillStrikeDatabase`, `BudgetDatabase`, `ClientCertificates`, `commerce_subscription_db`, `discounts_db`, `discount_infos_db`, `optimization_guide_hint_cache_store`, `parcel_tracking_db`, `PersistentOriginTrials`) | 3 each | 0 | |
| `Sessions\`, `blob_storage\`, `Cache\` | 0 | 0 | **empty** |

**Absent entirely:** `Default\IndexedDB\`, `Default\Service Worker\`, `Default\databases\`, `Default\Cookies` (the cookie DB lives at `Default\Network\Cookies`), and `Default\Extensions\`.

## 3. Storage: LocalStorage, SessionStorage, IndexedDB, Service Worker, HTTP cache

**Cache keys (Simple Cache / `index` / `data_0..3`): none.** `Default\Cache\` is empty (0 files). There is no HTTP response cache, so no URL cache keys exist. Step 7 yields nothing.

**LocalStorage (`Default\Local Storage\leveldb\`):**
- `000003.log` 258 B, `CURRENT` 16 B, `LOCK` 0 B, `LOG` 372 B, `LOG.old` 372 B, `MANIFEST-000001` 41 B.
- **No `.ldb` files.**
- The only record in `000003.log` is the LevelDB meta key `VERSION` = `1`. **Zero origin keys, zero localStorage key names.**
- Result: nothing to dump, so no token-shaped values are present.

**SessionStorage (`Default\Session Storage\`):** `000003.log` 68 B. Only the `version` key (value `1`). Empty of page data.

**IndexedDB:** absent. **Service Worker:** absent. **blob_storage:** present, empty.

## 4. Origins and navigation (URL-level evidence)

Only hosts and counts are reported. Paths and query strings are withheld.

- **History** (`Default\History` 212,992 B, copied and read `mode=ro`):
  - `urls`: 1 row. Its scheme is `file://`, which is a local file path. Path withheld. Length 69 B.
  - `visits`: 54 rows, all tied to that single `file://` URL.
  - `edge_urls`: 0 rows. `edge_visits` table present.
  - **No `http(s)` origin appears in history.** The Potassium frontend did not navigate to any web origin that Chromium recorded.
- **Top Sites** (`Default\Top Sites`): `top_sites` 1 row, host `www.office.com`. This is a stock Edge default, not Potassium-originated.
- **Favicons** (`Default\Favicons`): `icon_mapping` has no page hosts. Stock.
- **DIPS** (`Default\DIPS`): `config` 1 row, `bounces` 0, `popups` 0.
- **Reporting and NEL** (`Default\Network\Reporting and NEL`): `nel_policies` 0, `reporting_endpoints` 0, `reporting_endpoint_groups` 0.
- **Trust Tokens / Device Bound Sessions / Network Action Predictor / SharedStorage**: all zero-row tables (Network Action Predictor has 1 `resource_prefetch_predictor_metadata` row, no origins).
- **favorites_diagnostic.log** (868 B, 14 lines, 2026-07-16 to 2026-07-30): every line is `OnDoneLoading sync enabled: 0`. No URLs.
- **Binary hostname scan** (regex `https?://host`, hosts only): run over `BrowserMetrics-spare.pma`, `Local State`, `Network Persistent State`, `Trust Tokens`, `Shared Dictionary\db`, `Reporting and NEL`, and the three LevelDB `LOG` files. **0 hits in all of them.**
- **Not scanned (access denied to my read):** `Subresource Filter\Indexed Rules\38\10.34.0.84\Ruleset Data` and `Subresource Filter\Unindexed Rules\10.34.0.84\Filtering Rules*` / `Part-*`. These are stock Edge ad-block component lists (folder version `10.34.0.84`) and are not Potassium-specific.

**Cookies origin list: empty.** `Default\Network\Cookies` is a SQLite DB, schema version 24, with 22 columns in `cookies`, and **0 rows**. The `host_key` list is therefore empty. No cookie values were read.

## 5. Credential and token stores (counts only, no values)

- `Default\Login Data`: `logins` 0 rows, `insecure_credentials` 0, `password_notes` 0, `stats` 0. Other tables 0.
- `Default\Web Data`: all autofill, credit_card, address, IBAN, loyalty and token tables 0 rows. `edge_meta` 1 row.
- `Default\Vpn Tokens`: `vpn_token_config` 0, `vpn_metrics_config` 0.
- `Default\Network\Trust Tokens` and `Device Bound Sessions`: 0 rows.

Nothing token-shaped is stored in these stores.

## 6. Preferences and Local State (key names only)

`Default\Preferences` top-level keys (values withheld): `aadc_info`, `accessibility`, `account_tracker_service_last_update`, `autocomplete`, `autofill`, `bookmark`, `browser`, `commerce_daily_metrics_last_update_time`, `countryid_at_install`, `credentials_enable_service`, `edge`, `edge_journeys`, `edge_rewards`, `edge_ux_config`, `edge_vpn`, `edge_wallet`, `enterprise_profile_guid`, `extension`, `extensions`, `fsd`, `gaia_cookie`, `in_product_help`, `intl`, `language_dwell_time_average`, `language_usage_count`, `media`, `muid`, `optimization_guide`, `password_manager`, `personalization_data_consent`, `profile` (22 subkeys, includes `content_settings.exceptions` with 123 entries), `profile_network_context_service`, `reset_prepopulated_engines`, `safety_hub`, `saved_tab_groups`, `sessions`, `signin`, `spellcheck`, `syncing_theme_prefs_migrated_to_non_syncing`, `tab_search`, `typosquatting`, `user_experience_metrics`, `webrtc`.

`extensions.pinned_extensions` exists. The folder `Default\Extensions\` does not, so no extension code is installed in this profile.

`Local State` (13,025 B): 57 top-level keys, including `os_crypt` (present; value withheld), `profile`, `profiles`, `variations_*`, `edge`, `edge_ci`, `signin`. Value fields not reported.

**Read-out:** this profile is an Edge-stock WebView2 user-data dir. It contains no Potassium-specific keys (no custom origins, no app storage keys, no extensions, no service worker).

## 7. Crash telemetry

- `Crashpad\`: `settings.dat` 288 B, `throttle_store.dat` 20 B. `attachments\`, `reports\`, `metadata\`, `watson_metadata` are empty (0 crash reports).
- `BrowserMetrics-spare.pma` 1,310,720 B. No per-pid `BrowserMetrics-<pid>.pma` files exist. Hostname regex scan: 0 hits.

## 8. Other notable components (names and sizes only)

- `component_crx_cache\`: 9 component dirs (SHA-named, 1,355 B to 17,514,013 B) plus `metadata.json` 1,020 B. The metadata file was not parsed, so component identities are not resolved.
- `WidevineCdm\4.10.3050.1\`: 22,700,342 B.
- `Speech Recognition\1.15.0.1\`: 2,692,500 B.

## 9. Findings

1. **Potassium-specific WebView2 state is absent here.** The profile has no HTTP cache, no localStorage keys, no IndexedDB, no service worker, no cookies, and no `http(s)` history. Potassium's frontend does not persist anything into this profile that Chromium retained. This matches a stock WebView2 user-data dir.
2. **The `AppData\Local\Potassium\EBWebView` path named in the brief does not exist.** The only WebView2 profile found is under `Downloads\CorvusExec\...\Potassium.exe.WebView2\EBWebView\`. This is consistent with a WebView2 user-data folder sitting beside the exe.
3. **No credential material** is present (all credential and token store counts are zero).
4. **Metadata that does exist:** Chromium/Edge 150.x engine signature (from Preferences key names), `Default\History` contains one `file://` URL with 54 visits, `Top Sites` carries `www.office.com`.

## 10. Limits

- Walked the `AppData\Local\Potassium\` top level only. Did not descend into `autoexec\`, `scripts\`, or `workspace\`, which were out of scope.
- Two Subresource Filter ruleset dirs were access-denied and not scanned (section 4).
- `component_crx_cache\metadata.json` not parsed.
- LevelDB `.ldb` files are absent, so the requested first-4KB hex dump had nothing to dump.
- Negative results (empty dirs, zero rows) are reported as observed, not inferred from schema alone.
