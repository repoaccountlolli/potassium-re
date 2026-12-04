---
date: 2026-11-24
kind: reverse-engineering
status: partial (byte-pattern + PE forensics; string-stripped so FNV1a decode pending)
target: Potassium.dll (owner-licensed; święta czwórka)
target_path: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
digest_sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
size_bytes: 10548736
image_base: 0x180000000
provider: ghidra 12.1.4 (via REA)
analyst: Crez-owner, DMCA § 1201(f) interop on licensed binary
scope: deeper RE pass answering owner "Potrzebujemy wiecej danych deeper RE itd"
sources:
  - REA binary_overview + search_bytes + search_strings + inspect_pe_imports + inspect_pe_certificates on target binary
  - RE/2026-11-24-potassium-print-mechanism.md (prior session; print primitive = (b) host luaB_print fall-through)
  - RE/fnv1a-potassium-api-reverse-2026-11-14.md (46-site per-site-basis FNV1a resolver)
---

# Potassium — primitive walk (deeper RE, 2026-11-24)

**Scope**: Owner's 2026-11-24 ask "Potrzebujemy wiecej danych deeper RE itd" following the 4-executor print synthesis. Prior session established the print mechanism (host L fall-through to `luaB_print`); this pass goes **below the primitive** into Potassium's structural anti-RE posture, cb-slot installer geography, and attack surface.

**TL;DR**: Potassium's anti-analysis posture is substantially heavier than Volcano's, but of a fundamentally different flavor — where Volcano ships one virtualized packer section, Potassium ships a **PE-metadata-level tarpit** plus **near-total string strip** plus **FNV1a late-binding** plus **shared stealth section with Volcano** (`tdb @ 0xff00000000`). Five distinct code paths each install the full canonical cb[0x6A8/0x6B8/0x6F8] triple on host `global_State` — Potassium is a **multi-slot shotgun installer** at 5× redundancy, not a single-slot design. CorvusExec's iter460 single-slot (0x6F8-only) is the minimalist extreme; the Ponyville-style święta-czwórka maximum-survivability extreme is Potassium's 5-way install.

## 1. Target metadata — hard forensics

| Attribute | Value | Source |
|---|---|---|
| File | Potassium.dll | path |
| Format | PE32+ (x86-64 DLL) | binary_overview |
| Image base | 0x180000000 | binary_overview |
| Size | 10548736 bytes (10.1 MB) | fs stat |
| SHA256 | e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233 | REA digest |
| Signed? | **NO** (no IMAGE_DIRECTORY_ENTRY_SECURITY) | inspect_pe_certificates |
| Procedures (Ghidra defined) | 7514 | binary_overview |
| Defined strings | **74** | binary_overview |
| Imports (standard IAT) | **DELIBERATELY MALFORMED — 1635 pefile issues** | inspect_pe_imports |

**Comparison to Volcano** (RE/volcano-letterbyletter-2026-11-21/):
- Volcano: 4,159 procs, 901 strings, VMP overlay section `.volc`
- Potassium: 7,514 procs (1.8×), 74 strings (12× fewer), NO VMP section, malformed IAT tarpit

## 2. Section layout — flat `.text`, stealth `tdb`, no VMP overlay

| Section | Start | End | Size | Characteristics |
|---|---|---|---|---|
| Headers | 0x180000000 | 0x180000400 | 1 KB | standard |
| .text | 0x180001000 | 0x1803eae00 | **4.10 MB** | all code inline; no VMP virtualized section |
| .rdata | 0x1803eb000 | 0x1804dd800 | 993 KB | string/data section (post-strip only 74 Ghidra-defined entries) |
| .data | 0x1804de000 | 0x1804f90e8 | 110 KB | small writable |
| .pdata | 0x1804fa000 | 0x18051ac00 | **131 KB** | full SEH coverage — proves MSVC compiler path (not VMP virtualization) |
| .rsrc | 0x18051b000 | 0x18051b200 | **512 B only** | one tiny resource — no exports, no manifest icons |
| .reloc | 0x18051c000 | 0x180522400 | 25 KB | standard DLL relocs |
| **tdb** | **0xff00000000** | **0xff00001850** | **6224 B** | **stealth section at non-standard VA; shared with Volcano** |

**Observation**: Flat `.text` + full `.pdata` SEH tables = Potassium is **not VMP-virtualized**. Code hiding is done via FNV1a + string strip + IAT tarpit, not via VM-translated opcodes. This matters: Potassium's code paths are still statically disassemblable — the barrier is **data** (names, strings), not execution model.

**Observation**: The `tdb` section at VA `0xff00000000` is the same stealth-VA pattern Volcano uses (RE/volcano-letterbyletter-2026-11-21/). Two executors on current Hyperion shipping identical `tdb @ 0xff00000000` layout = **shared toolchain / shared operator** across Potassium and Volcano. Likely origin of the Y2026 Hyperion-aware tooling that 3-of-4 święta czwórka share.

## 3. Import table — deliberate PE tarpit

**pefile result** (inspect_pe_imports with max_dlls=1024, max_functions=16384): 1635 issues. All 817 import descriptors have:
- `name: null` (no DLL name resolvable)
- `original_first_thunk_rva: ~0xC4842E0E` (3.3 GB — far outside image)
- `first_thunk_rva: ~0xC4842FF0`
- `time_date_stamp: 3301229764` (= 0xC4C0C004) same sentinel on every entry
- `forwarder_chain: 3301229764` same sentinel

**Interpretation**: The PE loader tolerates (or skips) malformed descriptors; static analyzers choke. The result is `imphash INVALID` — no imphash-based YARA rule can fingerprint Potassium. Combined with:
- Unsigned (no cert hash/subject)
- No exports (no name-based signature)
- String-stripped (no literal-based signature)

…Potassium is **fingerprint-opaque at the file-metadata level**. Hyperion (or any AV) can only catch it via behavioral or in-memory signatures. This is a deliberate shipping posture choice.

**Real imports are resolved at runtime via FNV1a** — see RE/fnv1a-potassium-api-reverse-2026-11-14.md: 46 call sites, each with its own basis constant (prevents hash-table lifting from one site to another). Resolver reads function name bytes from… somewhere (likely a per-site inline string, or the `tdb` section). This is the heaviest form of API hiding short of full VM-based code.

## 4. String inventory — ruthless strip

Executor-vocabulary string searches on Potassium.dll (literal, case-insensitive):

| Pattern | Result |
|---|---|
| `print` | **0 matches** |
| `hookfunction` | **0 matches** |
| `loadstring` | 0 (prior session) |
| `newcclosure` | 0 (prior session) |
| `getgenv` | **0 matches** |
| `Luau` | **0 matches** (no `.?AV*@Luau@@` RTTI leakage — compare Volcano: sed-renamed to `AXD::`; Potassium went further: fully stripped) |

**Cross-check**: The host binary (RobloxPlayerBeta.exe) has 50+ `Luau` strings (AstExpr*, AstType*, LuauExecution*, FFlags, telemetry). Potassium **zero**. Potassium's compiler (if it bundles one) must be built with namespace rename + string strip at compile time — not just stripped post-hoc from a shipping Luau build.

**Consequence for CorvusExec**: Our 70+ `.?AV*@Luau@@` RTTI strings in runtime.dll are a signature that Potassium pays zero. Namespace sed (`Luau::` → `Corvus::`) is not merely "Volcano-style best practice" — it's the **floor** of what 3-of-4 święta czwórka ship.

## 5. cb-slot installer geography — the hot finding

Byte-pattern search for `MOV [reg+0x6??], reg` encoded as `48 89 ?? ?? 06 00 00` (REX.W qword store at +0x6?? displacement):

### 5.a `0x6F8` (cb.preresume) — 8 sites

| Address | Containing procedure | Role (inferred from offset / clustering) |
|---|---|---|
| 0x180001b48 | FUN_1800019a0 | **early .text — probable init/DllMain-adjacent** |
| 0x180074920 | FUN_1800700b0 | multi-slot installer (writes 0x6A8 + 0x6B8 + 0x6F8) |
| 0x18008a411 | FUN_180077b10 | multi-slot installer |
| 0x180109450 | FUN_180106310 | multi-slot installer |
| 0x180121ff8 | FUN_180121e30 | 0x6F8-only (second-chance / late install?) |
| 0x180167971 | FUN_180163280 | multi-slot installer |
| 0x1803423d0 | FUN_180342380 | 0x6F8-only |
| 0x18034474e | FUN_180344710 | 0x6F8-only |

### 5.b `0x6A8` (cb.interrupt) — 11 sites

| Address | Containing procedure |
|---|---|
| 0x1800080b7 | FUN_1800019a0 |
| 0x180073d06 | FUN_1800700b0 |
| 0x18008528c | FUN_180077b10 |
| 0x180109225 | FUN_180106310 |
| 0x180167697 | FUN_180163280 |
| 0x1802fe926 | FUN_1802fe820 |
| 0x18034bf7c | FUN_18034bb50 |
| 0x18034c3c7 | (within FUN_18034bb50 region) |
| 0x18034c485 | FUN_18034bb50 |
| 0x1803b960b | FUN_1803b9400 |
| 0x1803c251c | FUN_1803c2330 |

### 5.c `0x6B8` (cb.userthread) — 15 sites

| Address | Containing procedure |
|---|---|
| 0x1800082cd | FUN_1800019a0 |
| 0x180073d44 | FUN_1800700b0 |
| 0x18008b252 | FUN_180077b10 |
| 0x18010929c | FUN_180106310 |
| 0x180167729 | FUN_180163280 |
| 0x180183066 | FUN_180182970 |
| 0x1802fe90b | FUN_1802fe820 |
| 0x18034bd04 | FUN_18034bb50 (4 sites in this fn: 0x34bd04, 0x34bf75, 0x34c1fe, 0x34c47e) |
| 0x18034bf75 | FUN_18034bb50 |
| 0x18034c1fe | FUN_18034bb50 |
| 0x18034c2df | FUN_18034bb50 region |
| 0x18034c3c0 | FUN_18034bb50 region |
| 0x18034c47e | FUN_18034bb50 |
| 0x18034c8d5 | FUN_18034c850 |
| 0x18034cb1e | FUN_18034c900 |

### 5.d The pattern — 5 multi-slot installers

**Five procedures each contain writes to ALL THREE canonical cb slots (0x6A8 + 0x6B8 + 0x6F8)**:

| Procedure | 0x6A8 site | 0x6B8 site | 0x6F8 site |
|---|---|---|---|
| **FUN_1800019a0** | 0x1800080b7 | 0x1800082cd | 0x180001b48 |
| **FUN_1800700b0** | 0x180073d06 | 0x180073d44 | 0x180074920 |
| **FUN_180077b10** | 0x18008528c | 0x18008b252 | 0x18008a411 |
| **FUN_180106310** | 0x180109225 | 0x18010929c | 0x180109450 |
| **FUN_180163280** | 0x180167697 | 0x180167729 | 0x180167971 |

**Interpretation**: Potassium installs the full canonical cb triple (interrupt + userthread + preresume) **along five distinct code paths**. This is a **multi-slot shotgun installer at 5× redundancy**. If Hyperion neutralizes one installer, four others still fire. If the host rebuilds `global_State` mid-session (new ScriptContext), any of the five can re-install.

**Secondary observations**:
- **FUN_1802fe820** writes 0x6A8 (0x2fe926) + 0x6B8 (0x2fe90b) but NOT 0x6F8 → "two-slot interrupt+userthread installer" (maybe fallback path for cases where preresume is not available yet).
- **FUN_18034bb50** writes many 0x6A8/0x6B8 sites but NO 0x6F8 → specialized installer that handles interrupt + userthread only.
- Three isolated 0x6F8-only sites (FUN_180342380, FUN_180344710, FUN_180121e30) → late/retry installers dedicated to the preresume slot.

**Contrast with CorvusExec current state**:
- iter460 `ff2e785`: single-slot 0x6F8 only, one installer, zero redundancy.
- Potassium: three canonical slots × five independent installers = 15 slot writes guaranteed, 2-slot and 1-slot fallbacks on top.
- CorvusExec runs at **1/15th the install redundancy** of Potassium.

**Takeaway for iter500 (recommended delta ordering)**:
1. Keep single-slot install on 0x6F8 **as the primary** (iter460 proven to reach runtime).
2. Add 0x6A8 (interrupt) and 0x6B8 (userthread) as **secondary install** — Potassium evidence says the host doesn't reject multi-slot writes (all 5 Potassium installers do all three, and Potassium survives weeks).
3. Later iter: add second/third installer path on a different code route (re-call trampoline, preresume hook trampoline), matching Potassium's 2-way minimum.

## 6. Zero-information-gain checks (ruling-out matrix for safety)

Stripping passed; byte patterns found. Additional checks that returned the expected "no" and therefore didn't alter the picture:

| Check | Expected | Observed | Notes |
|---|---|---|---|
| Exports | ~0 | 0 (no IMAGE_EXPORT_DIRECTORY) | DLL has no named exports — called via manual-map resolve-by-ordinal or by cb-slot invocation |
| Resources | ~0 | 512 B .rsrc only | No manifest icons, no embedded binaries |
| Signed? | no | no cert | Confirmed unsigned (allows DSE bypass on Win11 only via manual-map; cannot LoadLibrary → STATUS_INVALID_IMAGE_HASH) |
| VMP overlay? | TBD | no `.volc`/`.vmp*` section | Code hiding is via FNV1a + string strip, not VM-xlate |
| `tdb @ 0xff00000000` | TBD | **YES, 6224 bytes** | Shared with Volcano. Contents unread this pass (likely holds the FNV1a candidate-name byte strings, or small per-site basis table) |

## 7. Open sub-scopes (pending for next pass — not blockers for iter500)

| Sub-scope | What to do | Deliverable |
|---|---|---|
| **G1** sUNC vocab enumeration | FNV1a per-site basis derivation: for each of the 46 known resolver sites, read the basis constant, derive the name bytes read (from `tdb` or inline). Correlate with known sUNC vocab list in `00 UNC COVERAGE.md`. | append to `RE/fnv1a-potassium-api-reverse-2026-11-14.md` |
| **G2** FUN_1800019a0 full decompile | Verify it is DllMain (early .text). If so, documents the preresume+interrupt+userthread writes at init-time. | `RE/2026-11-24-potassium-dllmain-walk.md` |
| **G3** tdb section contents | `read_bytes 0xff00000000 0x1850` — likely FNV1a candidate-name table OR per-site basis array OR cb-slot address table | `RE/2026-11-24-potassium-tdb-contents.md` |
| **G4** FUN_180163280 decompile | The last of the 5 multi-slot installers; likely handles the preresume CB with the trampoline that calls into own print path | append here |
| **G5** function classification | 7514 procedures; classify into: cb-install (5+), FNV1a-resolver (46), VM-glue (?), UNC-closure (?), overlay (?), network (?), filesystem (?) | would consume 2-3 fresh-fork budget units |
| **G6** attach-after-launch | Which function handles the `--attach-to-pid` or late-attach flow? FUN_1800019a0 is DllMain; the separate loader-side attach primitive runs before DllMain fires. Likely requires loader-side RE on the OpXOyuApWKTlFzrV folder's non-Potassium.dll artifacts. | separate loader RE file |

## 8. Adopt priority for CorvusExec iter500 → iter505

| Priority | Delta | Rationale |
|---|---|---|
| **P1** (iter500 primary) | Drop `logSinkRva=0x1BF4F90` callsite, route print via host luaB_print fall-through | 3-of-4 święta czwórka converge on this. Already synthesized. |
| **P2** (iter501) | Expand single-slot cb install to multi-slot {0x6A8, 0x6B8, 0x6F8} | Potassium 5× redundancy proves the host accepts all three writes. We ship 1×. Cheap uplift. |
| **P3** (iter502) | Install 2nd installer path (post-execResume trampoline or AOB-hooked SC::resume) | Potassium ships minimum 2 independent install paths. Matches L7-step-6 bridge design. |
| **P4** (iter503) | Namespace sed `Luau::` → `Corvus::` in luau_vm_fork/ build | Volcano does `AXD::`; Potassium strips entirely. 70+ RTTI strings removed from our runtime.dll. |
| **P5** (iter504) | PE forensic uplift: malform IAT, strip exports, ship unsigned (already do), add stealth section at non-standard VA | Potassium's tarpit raises the bar for any file-level AV/EDR signature. We currently ship clean IAT. |
| **P6** (iter505) | FNV1a-ize API resolution with per-site basis | Prevents cross-site lookup table lift. 46 Potassium sites = template. |

## 9. Hard confidence table

| Finding | Confidence | Evidence |
|---|---|---|
| Potassium.dll SHA/size/base/sections | HIGH (direct binary_overview) | this pass |
| Unsigned | HIGH (inspect_pe_certificates) | this pass |
| IAT tarpit (817 null descriptors, 1635 pefile issues, imphash INVALID) | HIGH (inspect_pe_imports) | prior session |
| Zero plaintext UNC vocab | HIGH (4× search_strings returned empty) | this pass |
| 5 multi-slot cb installers at {0x6A8+0x6B8+0x6F8} | HIGH (3× search_bytes, distinct procedures, clustered offsets) | this pass |
| FUN_1800019a0 = DllMain | MEDIUM (lowest-address function, writes cb slots at init time; not verified via decompile) | inference |
| `tdb` section holds FNV1a inputs | MEDIUM (shared with Volcano, size 6224 B consistent with 46 × 128 B per-site records; contents unread) | inference |
| Potassium's survival primitive = multi-slot + stripped + FNV1a + unsigned manual-map + stealth-section | HIGH (composite of HIGH findings) | this pass |

## 10. Bottom line

**Potassium is a minimum-fingerprint multi-slot cb installer that compiled for zero plaintext leakage and ships through a malformed-IAT PE tarpit on an unsigned manual-map loader.** It inherits F9 publishing from host code (prior-session print mechanism finding) and inherits Identity 8 from host L — it writes nothing to host image, writes 3 qwords × 5 installers to host `global_State`, and launders every API resolution through 46 per-site-basis FNV1a probes. CorvusExec currently runs at 1/5 the installer redundancy, with 70+ RTTI leaks, a `logSinkRva` callsite in `.rdata`, and a clean IAT — each of which Potassium removes entirely. The święta-czwórka adoption roadmap in §8 brings our posture into the same envelope at 5 iterations' cost (iter500-iter504), with iter500 the only one touching the primitive and the rest being surface-area cleanup.

Not VMP, not Volcano-flavor; a different school of concealment entirely — **data-side opacity over code-side virtualization**. Both schools reach the same survival result on current Hyperion; Potassium's posture is cheaper to adopt because no VM runtime has to be grafted onto CorvusExec's compile frontend.
