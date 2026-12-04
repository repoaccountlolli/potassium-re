# Potassium workspace sample: which sUNC candidate do scripts assume?

Date: 2026-11-30. Scope: read-only sampling of `C:\Users\dasti\AppData\Local\Potassium\` (`workspace/`, `autoexec/`, `scripts/`, `workspace_old_2026-10-08/`). Nothing uploaded, hashed externally, or modified. File paths are relative to `workspace/` unless noted. No full listings; aggregates and samples only.

## Verdict

**No candidate is confirmed by workspace usage.** The scripts assume sUNC names exist as bare globals at script start. That assumption holds under A, B, and C alike, so usage cannot separate them.

- Candidate A (Lua preamble): no evidence either way. Scripts never define their own sUNC globals, and no preamble text survives in `workspace/`.
- Candidate B (runtime-decrypt blob): not excluded. Nothing here shows the blob or its decryption.
- Candidate C (host-join synthesis): not excluded. Nothing here shows host-side join behavior.

What the workspace does establish is the **API surface** scripts depend on (table below). Which mechanism delivers it needs a runtime probe (for example, whether `hookfunction` is a global before any user script runs), not more file reads.

## 1. Directory inventory

| Dir | Status | Files | Notes |
|---|---|---|---|
| `workspace/` | exists | 16,995 | 8,531 `.lua`, 0 `.luau`, 0 `.moon` |
| `autoexec/` | exists, **empty** | 0 | No bootstrap file. Candidate A-as-bootstrap is not present here. |
| `scripts/` | exists | 6 | Tiny one-line loaders (98 to 4,940 B). See section 6. |
| `workspace_old_2026-10-08/` | exists | 416 | 276 `.txt`, 68 `.json`, 40 `.bak`, 5 `.lua`, 1 `.jsonl`, 1 `.iy`, images |

## 2. Extension distribution, `workspace/` (top 10)

| Rank | Ext | Count |
|---|---|---|
| 1 | `.lua` | 8,531 |
| 2 | `.bin` | 8,107 |
| 3 | `.txt` | 168 |
| 4 | `.png` | 76 |
| 5 | `.json` | 63 |
| 6 | `.ttf` | 9 |
| 7 | `.wav` | 8 |
| 8 | `.tsv` | 8 |
| 9 | `.rbxlx` | 7 |
| 10 | `.dat` | 3 |

Remaining ~15 files are in other or no extensions. `.luau` and `.moon` do not occur in `workspace/` at all.

## 3. What the 8,531 `.lua` files actually are

Classified by first 512 bytes plus directory name:

| Class | Count | Meaning |
|---|---|---|
| dump-dir | 4,892 | Under `*_dump*`, `corvus_dump`, `Corvus_bc_*`. Game-script dumps made by the dumper. |
| decompiled | 3,561 | Header `-- Decompiled with Potassium's decompiler.` Potassium decompiler output of game scripts. |
| dump-header | 15 | Dumper output with a dump header, not decompiled. |
| other | 63 | Authored or library files. This is the set that answers "what do scripts call". |

Caveat: the 4,892 + 3,561 dump and decompile files are game code captured by the executor, not user-authored scripts. sUNC counts over them mostly reflect the dumper's own tooling. **The authored-only histogram (section 4b) is the one to use for the verdict.**

Brand markers: 6 dump headers contain `Executor: Potassium v2.5.2` (a line written by `CorvusDumper.lua`, which takes its value from `identifyexecutor()`). `CorvusBytecodeDump.lua` contains the comment "Potassium's decompiler stopped understanding Roblox's Luau bytecode v14." That is the only Potassium-decompiler limitation note found.

## 4. sUNC call-site histogram

Pattern: `name` followed by `(`, `{`, or `"`/`'`. Counted as literal call sites, not identifiers.

### 4a. All 8,531 `.lua` files (includes dumps; use with caution)

Top results: `getgenv` 460, `request` 148, `isfile` 123, `cloneref` 125, `readfile` 122, `writefile` 112, `makefolder` 112, `loadstring` 110, `HttpGet` 103, `hookmetamethod` 42, `identifyexecutor` 40, `setclipboard` 35, `hookfunction` 28, `getnamecallmethod` 28, `keypress` 43, `gethui` 21, `getnilinstances` 9, `clonefunction` 6, `decompile` 4, `getscriptbytecode` 1, `getscripthash` 1, `getgc` 5, `getconnections` 1, `firesignal` 1, `newcclosure` 2, `checkcaller` 10, `getcustomasset` 5, `queue_on_teleport` 2, `sethiddenproperty` 5, `saveinstance` 2, `fireclickdetector` 4, `fireproximityprompt` 6, `setfpscap` 4, `getexecutorname` 5.

Zero hits anywhere in the tree: `getrawmetatable`, `setrawmetatable`, `getrenv`, `getreg`, `getinstances`, `rconsoleinput`, `rconsoleprint`, `rconsolecreate`, `HttpPost`, `WebSocket.connect`, `Drawing.new`, `getsenv`, `getcallingscript`, `compareinstances`, `isrbxactive`, `mouse1click`, `lz4compress`, `crypt.encrypt`, `debug.getupvalue`, `debug.setupvalue`, `debug.getinfo`, `filtergc`, `iscclosure`, `islclosure`, `replaceclosure`, `restorefunction`, `getthreadidentity`, `setthreadidentity`, `getspecialinfo`, `messagebox`, `setfflag`, `getsynasset`, `isnetworkowner`, `gethiddenproperty`, `getcallbackvalue`, `isfunctionhooked`, `restoreclosure`.

Note: `hookfunction` was listed twice in the search set, so its count appears once here as 28.

### 4b. Authored-only set (78 files, "other" class)

| Function | Call sites |
|---|---|
| `getgenv` | 450 |
| `isfile` | 121 |
| `makefolder` | 110 |
| `readfile` | 106 |
| `writefile` | 98 |
| `loadstring` | 94 |
| `HttpGet` | 77 |
| `request` | 74 |
| `cloneref` | 57 |
| `identifyexecutor` | 40 |
| `setclipboard` | 35 |
| `hookmetamethod` | 26 |
| `getnamecallmethod` | 22 |
| `gethui` | 21 |
| `hookfunction` | 12 |
| `getnilinstances` | 7 |
| `keypress` | 6 |
| `clonefunction` | 6 |
| `getexecutorname` | 5 |
| `sethiddenproperty` | 5 |
| `decompile` | 4 |
| `getcustomasset` | 3 |
| `queue_on_teleport` | 2 |
| `checkcaller` | 2 |
| `newcclosure` | 2 |
| `getscriptbytecode` | 1 |
| `getgc` | 1 |
| `getconnections` | 1 |
| `firesignal` | 1 |

Zero in authored set: `fireclickdetector`, `fireproximityprompt`, `setfpscap`, `saveinstance`, `getrawmetatable`, `getrenv`, `getreg`, `getinstances`, `rconsoleprint`, `Drawing.new`, `WebSocket.connect`, `debug.getupvalue`, `debug.getinfo`, `filtergc`, `replaceclosure`, `getsenv`, `getthreadidentity`, `setfflag`, `isfunctionhooked`.

Reading the table:
- The authored scripts lean on filesystem (`isfile`, `readfile`, `writefile`, `makefolder`), HTTP (`request`, `HttpGet`), `loadstring`, `getgenv`, and metamethod hooks (`hookmetamethod`, `getnamecallmethod`, `checkcaller`).
- `getrawmetatable` has zero call sites in authored code. Scripts reach metamethods through `hookmetamethod`, not `getrawmetatable`. That is a usage fact, not proof Potassium lacks `getrawmetatable`.
- `Drawing`, `WebSocket`, and the `rconsole*` family have zero call sites. Absence of usage does not show absence of implementation.

### 4c. Wrapper / fallback pattern

- `local X = X or function ... end` appears in **5 files** (`Corvus\AnimeDice.lua`, `Corvus\BuildAnAntEmpire.lua`, `Corvus\hub_bse.lua`, `Corvus\hub_df.lua`, `Corvus\OpenSeaForAnimals.lua`), and only for `getgenv`.
- `X = X or ...` at top level (for the other names): **0 files.**

Scripts do not shim sUNC names. They assume the globals exist. The one `getgenv` shim is a bootstrap guard, not evidence that Potassium lacks `getgenv`.

## 5. Representative samples

Selection: non-dump, non-decompiled, authored. Preview = first 1 KB, CRLF stripped.

### Sample 1. `Corvus\LocalLoader.lua`
- Size 1,247 B, mod 2026-11-11.
- Preview (first 1 KB, trimmed): runs `pcall`, checks `isfile` and `readfile` exist, reads `Corvus/index.json`, uses `HttpService:JSONDecode`, then calls `loadstring(readfile(...))()` for the hub path. It warns if `isfile`/`readfile` are not functions.
- Assumes: `isfile`, `readfile`, `loadstring` as globals. **Explicit guard** on `isfile`/`readfile`, the only one in the sample set.

### Sample 2. `gb_probe.lua`
- Size 3,157 B, mod 2026-11-12.
- Preview: a timing probe. Gates on a player name, waits for a game attribute, then reads `getgenv().GB_Stop` and calls it via `pcall`.
- Assumes: `getgenv` as a global, with a `pcall` guard on the stop hook.

### Sample 3. `gb_remote_probe.lua`
- Size 3,304 B, mod 2026-11-12.
- Preview: lists remotes, hooks `FireServer`/`InvokeServer` logging, exposes `getgenv().GB_Fire` and `getgenv().GB_Probe.stop()`.
- Assumes: `getgenv` as a global. Uses `hookmetamethod`/`getnamecallmethod`-style hooking per its design (the file header documents "hook" behavior; the exact sUNC call was not extracted).

### Sample 4. `CorvusDumper.lua`
- Size 50,870 B, mod 2026-10-06. Preview = first 1 KB.
- Preview: block comment in Polish describing a script/map dumper (v3). Flags are read from `getgenv()` before run (`CorvusDumpWorkspace`, `CorvusDumpSpy`, `CorvusDumpUseCache`).
- Assumes: `getgenv`, `writefile`, `readfile`. Writes a header line `Executor: <ex>  decompile: ...` into dump output. Where `<ex>` comes from was not traced in the dumper source; the `identifyexecutor()` usage seen in the authored set is a separate call site.

### Sample 5. `Corvus\hub_df.lua`
- Size 1,755,912 B (1.7 MB), mod 2026-10-23. Preview = first 1 KB.
- Preview: a single hub bootstrap. Sets `_G` identity keys, uses `getgenv()` as a boot-once lock with `os.clock()`, waits for `game:IsLoaded()`, then `ReplicatedStorage` probes.
- Assumes: `getgenv` (with the one `X = X or function` shim in the authored set). Identity keys are hwid-style and are not reproduced here.

Note: sample 1 (`LocalLoader`) and sample 5 (`hub_df`) show the strongest explicit sUNC dependence. Samples 2 and 3 are one-off probes and assume only `getgenv`.

## 6. `scripts/` folder (6 files)

All six are one-line or short loaders. Contents are third-party loader URLs; not reproduced here.

| File | Size | Shape |
|---|---|---|
| `Ajjans.luau` | 107 B | `loadstring(game:HttpGet(...))()` |
| `Corvus.luau` | 103 B | `loadstring(game:HttpGet(...))()` |
| `IY.luau` | 98 B | `loadstring(game:HttpGet(...))()` (Infinite Yield loader) |
| `Ouroboros.luau` | 470 B | Analytics wrapper (`task.spawn` + `pcall`) then `loadstring(game:HttpGet(...))()` |
| `Untitled_1.luau` | 56 B | `loadstring(readfile("Corvus/ThrowFoodForAnimals.lua"))()` |
| `Untitled_2.luau` | 4,940 B | Telemetry wrapper then a full game script (throw-food hub) |

Observation: the `scripts/` folder is the **user-facing launcher layer**. It leans on `loadstring`, `HttpGet`, and `readfile`, which matches the authored histogram. Nothing in it defines sUNC functions.

## 7. `autoexec/`

Empty. Zero files. There is no bootstrap that could define sUNC functions in Lua source form. **Candidate A's preamble is not present in the autoexec path on this machine.** That rules out A-as-autoexec only; it does not rule out A as an in-process preamble that the executor injects.

## 8. `workspace_old_2026-10-08/`

- Extensions: 276 `.txt`, 68 `.json`, 40 `.bak`, 23 `.png`, 5 `.lua`, 2 `.jpg`, 1 `.iy`, 1 `.jsonl`.
- sUNC grep over `.lua` and `.bak` (only files with hits):
  - `Dumper.lua`: `getgenv` 5, `loadstring` 3, `readfile` 3, `HttpGet` 1.
  - `Tour.lua`: `loadstring` 4, `readfile` 2, `getgenv` 2, `HttpGet` 1.
  - `lucide.lua`: `readfile` 1, `HttpGet` 1.
  - `SaveManager.lua`: `cloneref` 1.
  - `ThemeManager.lua`: `cloneref` 1, `getgenv` 1.
- API drift: the older format uses the same core set (`getgenv`, `loadstring`, `readfile`, `HttpGet`) and adds `cloneref` in library code. No older-only function names found. No drift signal that separates A, B, or C.

## 9. `.rbxlx` sampling

Seven files in `workspace/` root, 23.5 to 121.9 MB each. Streamed line by line (not fully loaded).

| File | Size | `Script`/`LocalScript`/`ModuleScript` class items | `ProtectedString` lines |
|---|---|---|---|
| `Place_114326934417838.rbxlx` | 116.2 MB | 6 / 6 / 631 | 650 |
| `Place_116456628154258.rbxlx` | 30.2 MB | 76 / 91 / 724 | 982 |
| `Place_117533937949084.rbxlx` | 60.1 MB | 98 / 293 / 743 | 1,427 |
| `Place_120219252362013.rbxlx` | 101.4 MB | 4 / 2 / 152 | 160 |
| `Place_137629355240872.rbxlx` | 23.5 MB | 4 / 5 / 326 | 340 |
| `Place_72858262610964.rbxlx` | 27.6 MB | 14 / 40 / 1,008 | 1,102 |
| `Place_90920025162454.rbxlx` | 70.5 MB | 4 / 15 / 325 | 340 |

Spot check (`Place_72858262610964.rbxlx`): `ProtectedString name="Source"` holds **plain-text decompiled source** (first hit: `-- Decompiled with Potassium's decompiler.`). `lua/bytecode` appears once as a `Name` string, and `-- Empty bytecode` placeholder sources appear 8 times. Compiled bytecode blobs were not found in the sampled lines.

**Verdict:** these are full place exports carrying Script source text, not metadata-only. The Script sources are Potassium-decompiled text, not user-authored and not raw bytecode. They confirm that Potassium's decompiler output is saved into `.rbxlx` form. They do not show how sUNC is delivered.

Caveat: only one file's `ProtectedString` contents were inspected. The other six were counted but not spot-checked.

## 10. Privacy and scope notes

- Nothing was sent anywhere. No hashes of workspace content were computed for transmission.
- The `hub_df.lua` identity keys and the luarmor/loader URLs in `scripts/` are not reproduced.
- No workspace file was modified.

## 11. Open items for the gap

1. The discriminator is runtime, not file-based: check whether sUNC names are present as globals before the first user script runs (A predicts a preamble-set environment; B and C predict host-set globals). This needs a live arm, which the pre-arm gate in MEMORY #20a governs.
2. Zero-hit names (`getrawmetatable`, `Drawing.new`, `WebSocket.connect`, `rconsole*`) are unverified as absent. Their absence from authored scripts does not establish that Potassium lacks them.
3. The 8,107 `.bin` files were not sampled. They appear under dump directories and were not in the gap's remit.
