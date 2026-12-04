---
scope: Roblox DataModel + Instance binding, game-event handlers, Roblox-Luau fork AST classes
binary: Potassium.dll BUILD-A (sha256 e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233, 10,548,736 B)
also: BUILD-B exists at install `(1)\bin\Potassium.dll` — 10,582,016 B, +33,280 vs BUILD-A — not walked in these forks
merges: F121 Instance binding + userdata search, F157 CExplorer class walk, F158 game-event handler RTTI, F259 Roblox-fork vs upstream Luau diff, F274 fork-only AST class deep walk
---

# Roblox integration — DataModel binding, game hooks, Luau fork

What Potassium ties into on the Roblox side (Instance tree, game events, `RBX::Instance*` ABI) and what Roblox-internal Luau fork it was built against.

## 1. Headline

**Zero Roblox-vocabulary strings in Potassium.dll at rest** (F121 — 40+ names × 2 encodings = 0 hits), but **RBX::Instance pointer ABI is baked in** via MSVC RTTI leaks from lambda captures (F157 `CExplorer::Render`, F158 three `OnTeleport`/`ForceDefaultCursor`/`SetGameMenuOpen` game-event handlers). Potassium is compiled against a **Roblox-internal Luau fork around 0.670-0.760** with **5 fork-only AST classes** (F259/F274 byte-cited VAs in BUILD-A). The fork ships `AstExprConstantInteger` (int64 literal path), `AstExprInstantiate` (solver-v2 explicit instantiation), `AstTypeOptional` (`T?` as first-class AST node), `AstStatDeclareExternType` (post-rename), and `AstStatClass` (pre-rename, retained for backward compat).

## 2. Roblox vocabulary at rest — the negative sweep (F121)

### 2.1 Service / Instance name strings — 0 hits

40+ Roblox / Luau userdata names searched in both plain ASCII and XOR-C4 across the full 10.55 MB binary:

**Services (0 hits each):** `Workspace`, `Players`, `ReplicatedStorage`, `game`, `Lighting`, `UserInputService`, `DataModel`, `RunService`, `HttpService`, `TweenService`, `ScriptContext`, `BindableEvent`, `LocalScript`, `ModuleScript`, `Camera`, `LocalPlayer`, `CoreGui`, `PlayerGui`, `Backpack`, `Character`, `Humanoid`, `HumanoidRootPart`, `RemoteEvent`, `RemoteFunction`

**Service accessors (0 hits each):** `FireServer`, `InvokeServer`, `GetService`, `FindFirstChild`, `WaitForChild`, `GetChildren`, `GetDescendants`, `GetPropertyChangedSignal`

**Roblox native types (0 hits each):** `CFrame`, `Vector3`, `Vector2`, `UDim2`, `UDim`, `Color3`, `BrickColor`, `Ray`, `Region3`, `NumberSequence`, `EnumItem`, `Enum.`

**Luau metamethod strings (0 hits each):** `__index`, `__newindex`, `__namecall`, `__call`, `__tostring`, `__metatable`, `__type`, `__len`, `__iter`, `__add`, `__eq`, `__lt`

**Luau C-API for userdata (0 hits each):** `lua_newuserdata`, `lua_setuservalue`, `luaL_newmetatable`, `luaL_argcheck`, `luaL_checkudata`, `lua_pushinstance`, `lua_toinstance`

**UNC closure ops (0 hits each):** `newcclosure`, `iscclosure`, `islclosure`

### 2.2 The handful of "hits" are unrelated

- `Instance` → 1 hit at `0x18047E8A8` = `"##Instances"` (ImGui window-list label, `##` = ImGui hidden-ID prefix)
- `Mouse` → 6 hits at `0x18047E8D0..0x18047E8F0` = `"Mouse 1".."Mouse 5"` (ImGui keyboard/mouse input name table)
- `Name` → 36 hits, all mbedTLS / X.509 fields (`alternativeName`, `AltName`, `commonName`, `givenName`, `structuredName`)
- `Connect`/`Disconnect` → libcurl TCP connection vocabulary (`"Connection was reset"`, `"Connection refused"`, `"Connection timed out"`)
- `Wait` → 3 hits = `"WSAWaitForMul"`, `"WaitForSin"`, `"WaitForMul"` (Windows API names in IMPORT table, XOR-C4'd per F19)
- `wait` → 12 hits, all libcurl (`multi_wait`, `"while waiting ..."`)

### 2.3 Interpretation

Three mechanisms consistent with the negative result (all three likely apply):

1. **Hashed-dispatch at rest** (confirmed by F15 FNV-1a resolver at `FUN_1801307b0` seed `0x811C9DC5` prime `0x01000193`; by F14 UNC dispatch is hashed, not string-driven). Roblox instance-name resolution goes through the same hash set — the raw strings never appear.

2. **Host-delegated userdata**. `luau-c-api-and-vm-sites.md` §1 confirms: **no Luau VM embedded**. Potassium rides host `RobloxPlayerBeta.dll`'s Luau via the cb-install triangle (`gS+0x6F8` preresume, `gS+0x6B8` userthread, `gS+0x6A8` interrupt). The host owns the Instance userdata — Potassium never registers its own `luaL_newmetatable("Instance", ...)` because host already did it before preresume fires.

3. **Runtime decryption of a vocabulary blob**. Candidate: the 64 KB encrypted blob at `0x180470000` (F09/F38 — higher entropy than surrounding `.rdata`, NOT XOR-C4). Could hold plaintext vocabulary at runtime after per-slot decrypt.

## 3. `RBX::Instance*` ABI — baked in via MSVC RTTI (F157, F158)

Despite zero Roblox name strings, the binary carries **direct references to the host's `RBX::Instance*` C++ type** through MSVC RTTI leaks from lambda captures.

### 3.1 CExplorer — Instance-tree UI panel (F157)

Potassium-own class `CExplorer` identified via Caesar+5 RTTI residue:

| Item | Address | Notes |
|---|---|---|
| TypeDescriptor 1 header | `0x1804e1170` | `type_info` vftbl at +0 = `0x180485b63` |
| TypeDescriptor 1 name | `0x1804e1180` | Caesar-encoded `.?FA<qfrgif_85>@?LU@??Wjsijw@HJcuqtwjw@@VJFFCCE@` |
| Caesar`HJcuqtwjw` inside | `0x1804e119d` | → plain `CExplorer` |
| TypeDescriptor 2 header | `0x1804e9670` | `type_info` vftbl at +0 = `0x180435b78` (DIFFERENT CRT) |
| TypeDescriptor 2 name | `0x1804e9680` | wraps `std::_Ref_count_resource<RBX::Instance*, <lambda>>` |

Caesar-decoded TD2 name:
```
.?AV?$_Ref_count_resource@PEAVInstance@RBX@@V<lambda_30>@?GP@??Render@CExplorer@@QEAAXXZ@@std@@
```

MSVC-demangled: `std::_Ref_count_resource< RBX::Instance*, <lambda in CExplorer::Render(void)> >`

**Reading:**
- `PEAVInstance@RBX@@` = `RBX::Instance *` (P=pointer, E=__ptr64, A=no-cv, V=class)
- Lambda `<lambda_30>` is defined inside `void CExplorer::Render(void)`
- The shared-pointer control block holds `RBX::Instance*` with a lambda deleter — i.e. Potassium holds owning references to Roblox DataModel nodes

**Conclusion:** `CExplorer::Render` walks the Roblox DataModel tree. `RBX::Instance` is Roblox's base class — every node in the DataModel (Workspace, Players, Lighting, every Part, every LocalScript) derives from it. The `std::shared_ptr<RBX::Instance*>` shape with a lambda deleter is exactly a tree-node ownership record for an in-overlay Instance explorer UI. `Render()` + MFC-convention UI naming + owner says "Instance explorer" = correct hypothesis.

**Negative byte-cite — no CExplorer vtable discoverable at rest:**
- `.?FAHJcuqtwjw@@` (Caesar RTTI direct) → 0 hits
- `.?AVCExplorer@@` (plaintext RTTI direct) → 0 hits

`CExplorer` is non-polymorphic (no virtual methods) → compiler emits no TypeDescriptor for the class itself; only the LAMBDAS inside `CExplorer::Render` have TypeDescriptors. Confirms the class is plain C++ (no inheritance/dispatch), does rendering through member functions only.

### 3.2 Three game-event handlers — `OnTeleport`, `ForceDefaultCursor`, `SetGameMenuOpen` (F158)

Three Caesar+5-encoded RTTI records for Potassium-authored game-event handler functions, each with TWO TypeDescriptors (short lambda TD + long `std::_Func_impl_no_alloc` wrapper TD):

| Encoded name | Plain name | Lambda TD VA | Wrapper TD VA |
|---|---|---|---|
| `TsYjqjuwty` | `OnTeleport` | `0x1804e1263` | `0x1804e97a9` |
| `KtwhjIjkfzqyHzwxtw` | `ForceDefaultCursor` | `0x1804e11e3` | `0x1804e977a` |
| `XjyLfrjRjszTujs` | `SetGameMenuOpen` | `0x1804e1223` | `0x1804e971a` |

Caesar-decoded C++ mangled signatures:

```
.?AV<lambda_1>@?1??ForceDefaultCursor@@YAX_N@Z@       → void ForceDefaultCursor(bool)
.?AV<lambda_1>@?1??SetGameMenuOpen@@YAX_N@Z@          → void SetGameMenuOpen(bool)
.?AV<lambda_1>@?1??OnTeleport@@YAXPEAVInstance@RBX@@@Z@ → void OnTeleport(RBX::Instance*)
```

Wrapper TypeDescriptors (partial-Caesar — outer `.?AV?$_` stays plain, inner class-name body is Caesar-shifted):

```
.?AV?$_Func_impl_no_alloc<V<lambda_1>@?1??ForceDefaultCursor@@YAX_N@Z@, X$$V>@std@@
.?AV?$_Func_impl_no_alloc<V<lambda_1>@?1??SetGameMenuOpen@@YAX_N@Z@,    X$$V>@std@@
.?AV?$_Func_impl_no_alloc<V<lambda_1>@?1??OnTeleport@@YAXPEAVInstance@RBX@@@Z@, X$$V>@std@@
```

MSVC `std::_Func_impl_no_alloc<L, R>` is the internal storage for a lambda `L` inside `std::function<R(...)>`. Each handler's body is wrapped in a `std::function` object before being registered as a host-event callback.

**Hypothesis on handler action** (from signature + name):

| Function | Signature | Likely action |
|---|---|---|
| `OnTeleport` | `void(RBX::Instance*)` | Registers a callback to Roblox `TeleportService` or `Player` teleport event; Potassium uses this to survive teleports (re-inject state, reattach scripts) |
| `ForceDefaultCursor` | `void(bool)` | Overrides Roblox's cursor. `true` = force default visible, `false` = release. UX for Potassium's own UI |
| `SetGameMenuOpen` | `void(bool)` | Programmatic toggle of Roblox's in-game menu. `true` = open, `false` = close. Likely used for keybind-inhibit or showing/hiding Potassium's overlay |

### 3.3 No walkable vtable chain from TD → COL → vftable

Searched `search_bytes` for each lambda TD's RVA32 as a 4-byte little-endian pattern:

| TD VA | RVA32 (LE bytes) | COL back-pointer hits |
|---|---|---|
| `0x1804e11c0` (ForceDefaultCursor lambda TD) | `c0 11 4e 00` | **0** |
| `0x1804e1200` (SetGameMenuOpen lambda TD) | `00 12 4e 00` | **0** |
| `0x1804e1240` (OnTeleport lambda TD) | `40 12 4e 00` | **0** |

Lambda-only classes rarely get their own vtables in MSVC (they inherit nothing and have no virtual methods). The REAL vtable lives on `_Func_impl_no_alloc<Lambda,...>` and its TD is the second set at `0x1804e9740+`. Walking those TD RVAs → vftables was not completed in F158 (MCP timeout mid-call); next fork with offline Python `pefile + mmap.find` should scan.

### 3.4 Dual `type_info` vftable pointers — single-CRT after all (F274 resolves)

Short lambda TDs use `type_info_vftbl = 0x180485b63`.
Wrapper `_Func_impl_no_alloc` TDs use `type_info_vftbl = 0x180435b78`.

F274 confirmed via XOR-C4 decode: the TRUE unified `type_info` vftable for every class in the binary is `0x180435b78` (plain, found alongside the std::exception vtable at `0x1803f3480` per `luau-c-api-and-vm-sites.md` §6.4). The `0x180485b63` value on short lambda TDs decodes to the same after XOR — **single CRT**, dual value is an artifact of partial encoding. F158's "dual-CRT hypothesis" retracted.

## 4. Roblox-Luau fork — 5 fork-only AST classes (F259 + F274)

### 4.1 71 total Luau RTTI records (F246 authoritative — F154's "84" overcounted)

In BUILD-A's `.data` at raw `0x4DEB00..0x4E8200`:
- **1 plain `@Luau@@` RTTI record**: `.?AVParseError@Luau@@` only
- **70 Caesar+5-encoded `@Qzfz@@` RTTI records**
- **Total: 71** Luau namespace classes

### 4.2 Of 71, five are Roblox-fork-only (never shipped in `luau-lang/luau@master`)

All five byte-cited in F274 with vftable + ctor-site evidence in BUILD-A:

| # | Class | TD VA | vftable VA | ctor-site VA | Size (bytes) |
|---|---|---|---|---|---|
| 1 | `AstExprConstantInteger@Luau` | `0x1804e2308` | `0x180480750` | `0x180152acc` | ≈ 0x30 |
| 2 | `AstExprInstantiate@Luau` | `0x1804e2398` | `0x180480570` | `0x1801520af` | ≥ 0x38 |
| 3 | `AstTypeOptional@Luau` | `0x1804e2538` | `0x180480780` | `0x1801467d9` | ≈ 0x28 |
| 4 | `AstStatDeclareExternType@Luau` | `0x1804e2500` | `0x1804806f0` | `0x18013e716` | ≈ 0x40 |
| 5 | `AstStatClass@Luau` | `0x1804e2bd8` | `0x180480a20` | `0x18013b3c0` | ≈ 0x48 |

Each has exactly ONE `lea rax, [vftable]` construction site in all 4 MB of `.text` — i.e. each is emitted from exactly one parser location. Parser spans `0x18013B000..0x180153000` (~96 KB of code).

### 4.3 Features these classes enable

| Class | Fork feature |
|---|---|
| `AstExprConstantInteger` | **int64 constant literals** for AOT type-inference (Roblox's Luau type-solver v2 flows integers through without implicit double-coercion). Upstream has only `AstExprConstantNumber(double)`. Byte-cite: F274 ctor at `0x180152acc` reads a `qword` value and stores at `[rbx+0x20]` (8-byte int64), with a separate `+0x28` int32 field (likely overflow/type-tag) |
| `AstExprInstantiate` | **generic type instantiation site** `foo<T>(x)` for solver-v2's type-function RFC. AST stores the target `AstExpr*` + `TypePackList` (16-byte span at +0x28..+0x37) |
| `AstTypeOptional` | **nullable type `T?`** as first-class type-expression. Upstream expresses `T?` as `AstTypeUnion({T, nil})`; Roblox's internal branch promotes it to a dedicated AST node for faster subtyping |
| `AstStatDeclareExternType` | `declare class X : Y` for Roblox's game-type-descriptor flow (`type Part = ...` at scope root). The **post-Oct-2025 rename** form of `AstStatDeclareClass` |
| `AstStatClass` | **Pre-rename** form, kept for AST backward compat during the rename transition window. Binary has BOTH, consistent with a build from Oct-Nov 2025 → Nov 2026 |

### 4.4 ClassVisitor — code-present but no RTTI record (F274 note)

F154 originally flagged `ClassVisitor@Compiler@Luau` as Roblox-only (would walk `AstStatClass`). F274's RTTI scan found NO TypeDescriptor for `ClassVisitor`. Two possibilities:
- (a) Templated — RTTI omitted for template-only visitors
- (b) Merged into `TypeMapVisitor` walk
- (c) Pure function so no vtable

Code presence not ruled out, but not byte-citeable at rest.

### 4.5 RobloxEncoder — Potassium-authored `BytecodeEncoder` subclass (F259)

`RobloxEncoder` RTTI entry at `0x1804e9830` + `0x1804e9858`, adjacent to upstream abstract base `BytecodeEncoder@Luau`. Upstream ships no concrete subclass of `BytecodeEncoder` — the base is an extension point exactly for this use case. Potassium's concrete subclass applies Roblox's per-build **opcode permutation** (F242 target) during bytecode emission.

This is NOT a fork-of-Luau artifact — it's Potassium-authored glue over upstream's extension API. Finding `RobloxEncoder` alone does NOT prove a Roblox-fork; only the 5 AST classes above do.

### 4.6 vftable shape — XOR-C4 covers vftables (F274 cross-cutting discovery)

Potassium's `.rdata` obfuscation covers **vftables fully**, not just metadata directories (TLS/LoadCfg/Debug per F241) and ImGui blob (F196). Every class vftable on disk is XOR-0xC4'd:

- `vftable[-8]` (back-ptr to COL as absolute 64-bit VA) — XOR-C4
- `vftable[0]` destructor VA — XOR-C4
- `vftable[1..N]` virtual methods — XOR-C4
- COL (Complete Object Locator) 24-byte struct — XOR-C4 entirely
- ClassHierarchyDescriptor (CHD) — XOR-C4

Two distinct obfuscation layers overlap on the RTTI chain:
- **Caesar+5** on type_info name strings (inside TypeDescriptor at +0x10)
- **XOR-0xC4** on vftables + COL + CHD + PE directories

The loader must patch vftables in-place at DllMain or via TLS callback before any virtual dispatch can succeed.

**9 AstNode descendants share 5-slot vftable shape** (byte-cited across all 9 fork + upstream classes walked by F274):

| Slot | Content | Target VA (decoded) | Role |
|---|---|---|---|
| 0 | class-specific destructor | varies | `~AstXxx()` unique per class |
| 1 | shared base helper | `0x1800C27F0` | `Luau::AstNode::visit(AstVisitor*)` or classIndex() |
| 2 | shared default no-op | `0x1801186D0` | `return 0` / `__purecall` |
| 3 | same | `0x1801186D0` | same |
| 4 | same | `0x1801186D0` | same |

BytecodeEncoder diverges: slot 0 @ `0x1802C9A90` (dtor), slot 1 @ `0x1803D76A0` (custom encodeOp body). Not an AstNode.

### 4.7 Fork provenance — Roblox-internal snapshot, not upstream-plus-patches

F259 reasoning:
- **Evidence for internal snapshot**: all 5 fork classes coexist with matching naming (`AstExprConstantInteger` vs upstream's hypothetical `AstExprIntLiteral`, etc.). Names match Roblox-internal conventions seen in leaked source bits + RobloxPlayerBeta symbol-table RE.
- **Evidence against upstream-plus-patches**: hand-patching upstream would likely produce ad-hoc naming; exact Roblox-internal naming suggests a snapshot copy.
- **Date pin**: F241 build timestamp 2026-11-11 23:00:09 UTC. Luau version floor 0.627 (F154), markers for 0.670+ per F185. Snapshot window: Oct 2025 → Nov 2026.

Potassium almost certainly pulled their Luau tree from a Roblox-public leak or from reversing RobloxPlayerBeta's symbols, not from `luau-lang/luau@master`.

## 5. The 7 Potassium-own UNC lambdas touching Roblox (cross-ref F203)

Per F203 (not in this subdir's source files, cross-ref only) + F160 + F275: 8 Potassium-authored lambdas inherit shared functor base `_Func_base<int,lua_State*,int*>` — MSVC's Luau C-function shape. Three of them have `RBX::Instance*` in their signatures (via `OnTeleport`'s arg) or interact with host Roblox state:

| Lambda | Arg | Roblox tie |
|---|---|---|
| `OnTeleport` | `RBX::Instance*` | teleport-event survival callback |
| `SetGameMenuOpen` | `bool` | toggles Roblox in-game menu |
| `ForceDefaultCursor` | `bool` | overrides Roblox cursor |

The other 5 (`rconsoleinput`, `decompile`, `request`, `HttpGet`, `messagebox`) don't touch Roblox types in their signatures.

## 6. Phase-C implications for CorvusExec

### 6.1 Don't emit Roblox-name string literals at rest

Any mention of `Workspace` / `Players` / `GetService` / `CFrame` / `__namecall` etc. in our `.rdata` would be a visibility gap vs Potassium (whose `.rdata` is entirely XOR-C4'd, zero Roblox string surface).

### 6.2 Hash-dispatch is already the path (post-pivot)

`corvus_hash_resolver.{cpp,hpp}` retained post-pivot `13c5e84`. Use FNV-1a 32 with seed `0x811C9DC5` + prime `0x01000193` to match Potassium's hash scheme.

### 6.3 Host-delegated Instance userdata

Once our preresume cb fires (`luau-c-api-and-vm-sites.md` §9 — cb @ `gS+0x6F8` on Roblox 0.747+) and we capture `L`/`co`, every `Instance` access goes through host's existing `__namecall` / `__index` metamethods. CorvusExec runtime does NOT need to call `luaL_newmetatable("Instance", ...)` or similar.

### 6.4 Luau compiler decision — three options

Per F259 §6 (pick one):

**(a)** Bundle upstream `luau-lang/luau@HEAD`. Gets 66/71 class match (misses 5 fork-only). Minimal effort; mitigates YARA risk IF the signature doesn't target Luau class-name strings (it doesn't per F199).

**(b)** Hand-add the 5 fork-only AST nodes to upstream at Phase-C build time. Each is ~50 lines of C++. Gets exact byte-parity on Luau class name strings. Safer if Hyperion YARA ever gets smarter.

**(c)** Don't ship Luau compiler at all. Offload compile to host's own `luau_compile` via ScriptContext hook. Removes all 71 class names from `runtime.dll .rdata`. Saves ~6 KB `.data` footprint + removes a YARA signature class. Downside: needs host `luau_load` VA (pending F187 handoff). **F186 recommends this option**.

### 6.5 XOR-C4 cover MUST include vftables + COLs

A YARA rule that matches `0x01 0x00 0x00 0x00 0x00 0x00 0x00 0x00 0x00 0x00 0x00 0x00 <TD_RVA>` (COL fingerprint for 64-bit MSVC classes) will miss Potassium — and must miss CorvusExec too. Phase-C post-link obfuscator must XOR-C4 every vftable + COL + CHD.

### 6.6 Caesar+5 on type_info names is orthogonal — keep both

`.?AV` → `.?FA`, letters +5 mod 26, digits +5 mod 10. Independent from XOR-C4 and MUST be applied to all `type_info` name strings post-link.

### 6.7 If CorvusExec later ports Instance explorer

The primitive to replicate is `std::shared_ptr<RBX::Instance*>` with a deleter lambda — holding the selected Instance by shared_ptr rather than raw pointer. Reason: an Instance can be destroyed by the host (`Parent = nil` → GC); raw pointer dangles, shared_ptr with custom deleter can snapshot or weak-ref safely.

### 6.8 Game-event handlers belong in runtime.dll

`OnTeleport(RBX::Instance*)`, `ForceDefaultCursor(bool)`, `SetGameMenuOpen(bool)` are feature goals, not scan-visibility goals. All three are typical executor features. Match Potassium's `std::function<void(...)>` wrap shape if we ship them.

### 6.9 RTTI leak discipline

Posture audit must confirm CorvusExec's own lambda-captures don't leak function names through RTTI. Either:
- (a) strip RTTI (`/GR-`)
- (b) run the same Caesar+5 obfuscator pass post-link
- (c) write handlers as plain functions (no lambda wrap)

## 7. Open items (next-fork territory)

- **F242**: Dump Roblox's per-build opcode permutation table from `RobloxEncoder` concrete subclass. Needed for options (a)/(b) in §6.4.
- **F187**: Host `luau_load` VA in `RobloxPlayerBeta.dll`. Needed for option (c) in §6.4.
- **F276**: BUILD-B diff (10,582,016 B / `2F7E7A1CA9642AAB…`). +33 KB vs BUILD-A. Likely build-nonce byte, updated opcode permutation, or minor feature delta.
- **ClassVisitor resolution** (F274 §6.2): template-only? merged into TypeMapVisitor? Code presence not ruled out.
- **64 KB encrypted blob at `0x180470000`**: is it an sUNC vocabulary blob (per §2.3 hypothesis 3), the ImGui ProggyClean font (per F196), or crypto key material? Not XOR-C4; needs different decryption attempt.

## 8. Cross-references

- `luau-c-api-and-vm-sites.md` §7 — 916 Instance-constructor vtable entries (16 tables @ 66 slots) wrapping Roblox C++ Instance methods. Not UNC; out-of-scope for sUNC clone without reverse-engineering every RobloxPlayerBeta Instance class.
- `callback-slots-and-hooks.md` — cb-install triangle wiring Potassium's preresume into host's `global_State` callbacks
- `unc-dispatch-and-vocabulary.md` — the 12 Potassium-own name strings (includes `OnTeleport`, `SetGameMenuOpen`, `ForceDefaultCursor`); Candidate A/B/C for how the full sUNC surface reaches the user (preamble in outer Tauri UI wins)
- `luau-compiler-and-ast.md` — 71 Luau RTTI records (F246), version pin, visitor base 66-slot vtable

## 9. Source files (archived in `_sources/`)

- F121 — Instance / Roblox object binding search (40+ userdata names, negative) (7 KB)
- F157 — CExplorer class walk (RTTI leak via `std::_Ref_count_resource<RBX::Instance*, <lambda>>`) (14 KB)
- F158 — game-event handlers OnTeleport / ForceDefaultCursor / SetGameMenuOpen (lambda-TD + wrapper-TD) (9 KB)
- F259 — Roblox-fork vs upstream Luau diff (5 fork-only AST classes classified) (6 KB)
- F274 — fork-only AST class deep walk (byte-cited TD + vftable + ctor-site + sizes) (13 KB)
