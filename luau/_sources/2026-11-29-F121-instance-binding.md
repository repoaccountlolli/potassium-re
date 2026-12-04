---
fork: F121
scope: Instance / Roblox object binding (userdata) — XOR-C4 string search + Luau userdata binding site hunt
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
verdict: NEGATIVE — zero Roblox-userdata-binding strings in Potassium.dll at rest
---

# F121 — Instance / Roblox object binding search

## 0. TL;DR

**Verdict: Potassium does NOT carry string-based Roblox userdata binding at rest.**

- 40+ target Roblox / Luau userdata vocabulary strings searched, in both plain ASCII and XOR-C4 encodings, across the entire 10.55 MB binary.
- **0 hits** for: `Workspace`, `Players`, `ReplicatedStorage`, `game`, `Lighting`, `UserInputService`, `DataModel`, `RunService`, `HttpService`, `TweenService`, `ScriptContext`, `BindableEvent`, `LocalScript`, `ModuleScript`, `Camera`, `LocalPlayer`, `CoreGui`, `PlayerGui`, `Backpack`, `Character`, `Humanoid`, `HumanoidRootPart`, `RemoteEvent`, `RemoteFunction`, `FireServer`, `InvokeServer`, `GetService`, `FindFirstChild`, `WaitForChild`, `GetChildren`, `GetDescendants`, `GetPropertyChangedSignal`.
- **0 hits** for Roblox-native type names: `CFrame`, `Vector3`, `Vector2`, `UDim2`, `UDim`, `Color3`, `BrickColor`, `Ray`, `Region3`, `NumberSequence`, `EnumItem`, `Enum.`.
- **0 hits** for Luau metamethod strings: `__index`, `__newindex`, `__namecall`, `__call`, `__tostring`, `__metatable`, `__type`, `__len`, `__iter`, `__add`, `__eq`, `__lt`, etc.
- **0 hits** for Luau C-API: `lua_newuserdata`, `lua_setuservalue`, `luaL_newmetatable`, `luaL_argcheck`, `luaL_checkudata`, `lua_pushinstance`, `lua_toinstance`.
- **0 hits** for UNC closure ops: `newcclosure`, `iscclosure`, `islclosure`.

The handful of "hits" that DO exist are all unrelated:
- `Instance` → 1 hit at `0x18047e8a8` = `"##Instances"` — Dear ImGui overlay label (`##` is ImGui's ID-hide prefix), not Roblox.
- `Mouse` → 6 hits at `0x18047e8d0..0x18047e8f0` = `"Mouse 1".."Mouse 5"` — ImGui keyboard/mouse name table.
- `Name` → 36 hits, all mbedTLS / X.509 fields (`alternativeName`, `AltName`, `commonName`, `givenName`, `structuredName`).
- `Connect`/`Disconnect` → libcurl TCP connection vocabulary (`"Connection was reset"`, `"Connection refused"`, `"Connection timed out"`).
- `Wait` → 3 hits = `"WSAWaitForMul"`, `"WaitForSin"`, `"WaitForMul"` — Windows API names in the IMPORT table (XOR-C4'd per F19).
- `wait` → 12 hits, all libcurl (`multi_wait`, `"while waiting ..."`).

Byte-cite every claim: all strings decoded via `data[off] ^ 0xC4` from Python read of the raw .dll this session; offsets + VAs cross-checked against the section header table from F01.

## 1. Interpretation

Three mechanisms consistent with the negative result, in order of plausibility (all three may apply):

1. **Hashed-dispatch at rest** (confirmed by F15: FNV-1a 32-bit resolver at `FUN_1801307b0` seed `0x811C9DC5` prime `0x01000193` + xxHash32/64 clusters; confirmed by F14: UNC dispatch is hashed, not string-driven). Roblox instance-name resolution goes through the same hash set — the raw strings never appear.

2. **Host-delegated userdata**. F15 confirmed: **no Luau VM embedded**. Potassium rides host `RobloxPlayerBeta.dll`'s Luau via the cb-install triangle (`gS+0x6F8` preresume, `gS+0x6B8` userthread, `gS+0x6A8` interrupt). The host owns the instance userdata — Potassium never needs to produce its own `luaL_newmetatable("Instance", ...)` because host already registered it before our preresume fires.

3. **Runtime decryption of a vocabulary blob**. Potassium could XOR-C4 decode a packed vocabulary table at runtime (not per-string, but as a bulk blob). F09 found one 64KB encrypted `.rdata` blob at file offset `0x470000` with higher entropy than the rest — a candidate holding the plaintext vocabulary at runtime. Not probed further in this fork.

## 2. The `##Instances` cluster neighborhood — what it actually is

The one `Instance` hit at `0x18047e8a8` decodes to `"##Instances"`. Surrounding strings at `0x18047e800..0x18047e9d4` (XOR-C4 decoded):

```
0x18047e800  "%s, %.0fpx"
0x18047e857  "ntdll.dll"
0x18047e868  "RtlVerifyVersionInfo"
0x18047e880  "shcore.dll"
0x18047e890  "GetDpiForMonitor"
0x18047e8a8  "##Instances"      <- ImGui window-list label
0x18047e8bc  "%.*s"
0x18047e8c4  "None"
0x18047e8d0  "Mouse 1".."Mouse 5"
0x18047e8f8  "Backspace","Enter","Pause","Caps Lock","Escape","Space",
             "Page Up","Page Down","Home","Left","Right","Down",
             "Print Screen","Insert","Delete","Left Win","Right Win",
             "Menu","Num 0".."Num 3"...
```

Every neighbor is a Dear ImGui / overlay-backend input name. `##Instances` is ImGui's label-with-hidden-ID convention (`##` prefix suppresses the visible part, keeps the ID unique). It's the **overlay UI's window list**, not a Roblox userdata registry. Confirms Potassium bundles an overlay backend (F19 saw D3DCOMPILER_47 in the IMPORT list — overlay renderer).

## 3. Cross-fork context

- **F07 (XOR-C4 pattern scan)**: XOR-0xC4 is the uniform obfuscation key over all `.rdata` strings. Any Roblox userdata binding string would show up here if emitted at rest.
- **F14 (UNC vocabulary)**: 80/85 sUNC names have ZERO string presence across all 4 encodings. Same mechanism as this fork's negative result.
- **F15 (Luau constants)**: no Luau VM embed. Zero `RBXL`/`\x1BLuaQ` magic. Zero Luau strings anywhere. Preresume handler = 12-state scheduler switching on `co+0x738` coroutine status, not an opcode interp.
- **F19 (Windows API fingerprint)**: 484 IAT slots / 26 DLLs, confirms heavy D3D11 / D3DCOMPILER_47 / IMM32 / shcore — all overlay-backend infrastructure. `##Instances` ImGui label fits.
- **F13 (xref map)**: cb-install triangle wires the preresume handler; the handler calls host Luau through hash-resolved vtable pointers in `.rdata` (XOR-C4'd pointer tables per F16).

## 4. Phase C implications

For CorvusExec clone:

1. **Do not emit Roblox-name string literals** at rest. Any mention of `Workspace` / `Players` / `GetService` / etc. in our `.rdata` would be a visibility gap vs Potassium (whose `.rdata` is entirely XOR-C4'd, zero Roblox string surface).

2. **Hash-dispatch is the already-chosen path** — `corvus_hash_resolver.{cpp,hpp}` (retained post-pivot per F14) is the correct primitive. Use FNV-1a 32-bit with seed `0x811C9DC5` + prime `0x01000193` to match Potassium's hash scheme, so any downstream static comparison aligns.

3. **Host-delegated instance userdata**: once our preresume cb fires and we capture `L`/`co`, every `Instance` access goes through host's existing `__namecall` / `__index` metamethods — we never register our own. CorvusExec runtime does NOT need to call `luaL_newmetatable("Instance", ...)` or similar.

4. **Vocabulary blob candidate**: if we need bulk plaintext vocabulary at runtime (operator-visible names for a REPL, logging, error messages), encrypt it into a single XOR-C4 blob in `.rdata` and decrypt on first use — matches Potassium's 64KB encrypted blob at `0x470000` (F09).

## 5. Search method & reproducibility

Script run this session: `/tmp/f121_scan.py` + `/tmp/f121_metamethods.py` + `/tmp/f121_extras.py`.
- Open `Potassium.dll` raw, parse PE header + section table, map file offsets to VAs.
- For each target: compute `pat = bytes(b ^ 0xC4 for b in target.encode('ascii'))`, call `data.find(pat, pos)` in a loop, record `(file_offset, va, section)` of every hit.
- Decode context window `data[off-6:off+len+6] ^ 0xC4` to verify the hit is the literal target (not a coincidental byte pattern).

All results byte-cited from this session's reads of `sha256:e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233`.

## 6. Open items (not in F121 scope — for follow-up forks)

- The 64KB higher-entropy blob at file offset `0x470000` (F09 candidate): decrypt + inventory. If it holds Roblox vocabulary at runtime, that's the source we'd need to match.
- Hash-set reconstruction: given FNV-1a(0x811C9DC5, 0x01000193), can we enumerate the probe table at runtime and map hash → name? Requires live attach or memory dump; out of rest-only RE scope.
- ImGui overlay backend: separate scope — the overlay is a UX surface, not part of the cb-install core.
