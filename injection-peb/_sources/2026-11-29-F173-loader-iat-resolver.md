---
status: done
fork: F173
topic: loader.exe IAT XOR-C4 resolver
started: 2026-11-29
finished: 2026-11-30
binary_studied: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Decompiler.exe
sha256: eb9cdc2394b3a807de2edb19d7dc1b8115227e4bc5686a93cd9f712de5b4952f
size: 2,788,352 bytes
timedate_stamp: 0x6ADA1EB0  # 2026-10-27 09:12:16 UTC
image_base: 0x140000000
---

# F173 — Potassium loader XOR-C4 IAT resolver walk

**Directive:** Find Potassium's loader `.exe`, byte-cite its XOR-C4 IAT decrypt loop and the IAT patching routine that makes `Potassium.dll` runnable.

**Headline:** `OpXOyuApWKTlFzrV\bin\Decompiler.exe` is **NOT the Potassium loader**. Byte evidence proves it is `luau-lifter`, a Rust-built Luau bytecode decompiler (a dev-tool). **No XOR-C4 IAT resolver exists in this binary.** The actual load+patch chain lives elsewhere — most plausibly inside `Potassium.dll` itself (self-injector pattern) or in a separate binary not present at this install path.

## 1. Byte evidence that Decompiler.exe is luau-lifter (Rust decompiler)

All offsets virtual; image base `0x140000000`.

### 1a. Rust crate fingerprints in `.rdata`

| Token | Hits | First VA |
|---|---|---|
| `luau-lifter` | 15 | `0x1401f7935` |
| `.rustup` | 41 | `0x1401f78af` |
| `.cargo` | 55 | `0x1401f980f` |
| `rust\library` | 41 | `0x1401f78f1` |
| `rayon-core` | 9 | `0x1401fa0b4` |
| `petgraph` | 17 | `0x1401f9824` |
| `indexmap` | 7 | `0x1401f9b99` |
| `fixedbitset` | 4 | `0x1401f9c7e` |
| `mimalloc` | 7 | `0x1401f8980` |

### 1b. Luau-lifter-specific fingerprints

| Token | VA | Context |
|---|---|---|
| `Errorluau-lifter\src\lib.rs` | `0x1401f7930` | Rust panic location — project root |
| `ast\src\inline_locals.rs` | `0x1401f9bd8` | Decompiler AST pass |
| `,); likely control-flow-flattened obfuscation` | `0x1401f7b37` | Decompiler emits this comment when it sees CFF |
| `NilBooleanNumberStringTableFunctionThreadUserdataVectorBufferIntegerAny` | `0x1401fa2d8` | Luau value-type enum (concat) |
| Rust toolchain path baked in: `C:\Users\Admin\.rustup\toolchains\nightly-x86_64-pc-windows-msvc\lib/rustlib/src\...` | `0x1401f78a0` | Build host = `Admin` user, nightly msvc |

### 1c. Rust stdlib error vocabulary

Massive concatenated `NotFoundPermissionDeniedConnectionRefused...OutOfMemoryInProgressOtherUncategorized` at `0x140202018` — Rust `std::io::Error` kind vocabulary.

## 2. Byte evidence against XOR-C4 IAT resolver

### 2a. Instruction-level — ZERO `xor byte[reg], 0xC4`

Scanned all 2,054,144 bytes of `.text` for `80 3? C4` (xor byte reg, 0xC4 with direct ModRM):

```
Pattern                        Hits  First VA
xor byte[rax],0xC4             0
xor byte[rcx],0xC4             0
xor byte[rdx],0xC4             0
xor byte[rbx],0xC4             0
xor byte[rsi],0xC4             0
xor byte[rdi],0xC4             0
xor byte[rax+disp8],0xC4       0
xor byte[rcx+disp8],0xC4       0
xor byte[rdx+disp8],0xC4       0
```

Top `xor byte[reg], imm8` immediates across the whole .text:

```
imm=0xC0: 4 hits
imm=0x01: 3 hits
imm=0xFF: 3 hits
imm=0xC9: 2 hits
imm=0x03: 1 hit
...
imm=0xC4: 0 hits
```

**Zero** instructions xor a byte with `0xC4`. A single-byte XOR-C4 IAT or string decoder cannot exist here without the primitive.

### 2b. SIMD-level — no `pxor xmm?, [c4c4c4c4]` constants

Searched for runs of `C4C4C4C4C4C4C4C4` as pointable SIMD mask: the only runs this long appear in `.rdata` as **alignment padding between IMPORT descriptors / RTTI blocks**. They are reached by no `xor`/`pxor` instruction in `.text` (the xor hunt above). They are pad bytes, not a key.

### 2c. No needle under any XOR-single-byte key

Attempted byte-cited needle search across all 255 non-zero keys for `ntdll`, `NtMapViewOfSection`, `NtCreateSection`, `WriteProcessMemory`, `OpenProcess`, `VirtualAllocEx`, `CreateRemoteThread`, `Potassium`, `RobloxPlayerBeta`, `LdrLoadDll`. **Zero hits** for every (key, needle) pair. No single-byte XOR obfuscation of injection vocabulary in this binary.

## 3. Byte evidence against this being the Potassium loader

### 3a. Zero Potassium/Roblox string references

Full-file (every section) scan, ASCII and UTF-16LE:

| Token | ASCII hits | UTF-16LE hits |
|---|---|---|
| `Potassium` | 0 | 0 |
| `Potassium.dll` | 0 | 0 |
| `Potassium.exe` | 0 | 0 |
| `Roblox` | 0 | 0 |
| `RobloxPlayerBeta` | 0 | 0 |

A loader must at some point name its payload. A dynamic-resolve pattern builds the string on the stack and the `mov imm64, <qword>` stack-string hunt returned 82 candidates — all Rust error messages (`"uespemos"` = `"somepseu"` fragment of `"somepseudorandom"`, etc.), none matching Potassium / Roblox substrings.

### 3b. Import table has no cross-process APIs

IAT (0x1401f7000 range) contains:

- `LoadLibraryA` (6 call sites), `GetProcAddress` (30 call sites) — dynamic resolution of a small set
- `CreateFileMappingFromApp` (1 site: `0x1401ae490`), `MapViewOfFileFromApp` (1 site: `0x1401ae5a5`) — **single-process** mapping, 0x115 bytes apart in one procedure
- `OpenProcessToken` + `AdjustTokenPrivileges` + `LookupPrivilegeValueA` — one call each (0x1401dfb08, 0x1401dfb60); paired with the string `SeLockMemoryPrivilege` at `0x1401f92c0` → this is **mimalloc's huge-pages privilege**, NOT SeDebugPrivilege

**Missing** (direct) — expected in an injector, not present:

- `OpenProcess`, `VirtualAllocEx`, `VirtualProtectEx`, `WriteProcessMemory`, `ReadProcessMemory`, `CreateRemoteThread`, `NtMapViewOfSection`, `NtCreateSection`, `NtQueueApcThread`, `NtResumeThread`

### 3c. GetProcAddress / LoadLibraryA uses are stdlib fallbacks

The 30 `GetProcAddress` + 6 `LoadLibraryA` call sites resolve **only** these plaintext API names (all in `.rdata`):

| VA | API | Purpose |
|---|---|---|
| `0x1401f9308` | `kernelbase.dll` | mimalloc probe |
| `0x1401f9318` | `VirtualAlloc2FromApp` | mimalloc probe |
| `0x1401f9330` | `VirtualAlloc2` | mimalloc probe |
| `0x1401f9340` | `ntdll.dll` | Rust stdlib keyed-event fallback |
| `0x1401f9350` | `NtAllocateVirtualMemoryEx` | mimalloc huge-page probe |
| `0x1401f9370` | `kernel32.dll` | stdlib |
| `0x1401f9380` | `GetCurrentProcessorNumberEx` | Rust `current_cpu()` on older win |
| `0x1401f93b8` | `GetNumaNodeProcessorMaskEx` | Rust NUMA probe |
| `0x1401f93f0` | `GetNumaNodeProcessorMask` | Rust NUMA probe |
| `0x1401f9410` | `GetNumaHighestNodeNumber` | Rust NUMA probe |
| `0x1401f9448` | `GetPhysicallyInstalledSystemMemory` | Rust mem probe |
| `0x1401f9670` | `psapi.dll` | Rust stdlib |
| `0x1401f9698` | `bcrypt.dll` | Rust ring/rand fallback |
| `0x140200840` | `dbghelp.dll` | Rust panic stack walk |
| `0x140211fd8` | `ntdll.dll` + `NtCreateKeyedEvent`/`NtReleaseKeyedEvent`/`NtWaitForKeyedEvent` | pre-Win8 `WaitOnAddress` fallback |

Every dynamic resolution is Rust stdlib or mimalloc. **Not one** is an injection primitive.

## 4. Install layout corroboration

Potassium install dir `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\`:

- `Potassium.exe.WebView2\` (UserData folder; name proves original exe was `Potassium.exe`)
- `WebView2Loader.dll` (MS WebView2 runtime)
- `msvcp140.dll`, `vcruntime140.dll`, `vcruntime140_1.dll` (VC++ runtime)
- `autoexec.lnk`, `scripts.lnk`, `workspace.lnk` (shortcuts into data dirs)
- `bin\Decompiler.exe` (this binary — Rust luau-lifter, 2.7 MB)
- `bin\Potassium.dll` (payload, 10.5 MB — object of F01..F136 study)
- `bin\monaco\*` (Monaco web editor assets)
- `bin\data.json`, `bin\settings.json`, `bin\tabs.json`, `bin\user.bin` (editor state)
- `bin\themes\*`

`bin\Decompiler.exe` is the **bundled bytecode decompiler side-tool** that Monaco invokes to decompile pasted Luau bytecode. The folder name `Potassium.exe.WebView2\` hints there was once a `Potassium.exe` next to it (the main UI shell), but it is not present in the current install snapshot.

## 5. What the loader must look like (not found this session)

Given the Potassium.dll posture already established (F01..F136 in `Potassium-RE/`):

- `.rdata`-only XOR-0xC4 obfuscation of IMPORT descriptors, OFT thunks, hint/names, LoadConfig, TLS Directory, Debug Directory, strings
- `/GS` ON, 36 inline PEB-walks for runtime API resolution
- Zero exports, zero delay-load imports
- 3273 `GetModuleHandleA` FF25 thunks that are **cosmetic decoys** (per F51)
- Resolver is **FNV-1a with per-call-site custom seed** (per F51/F52) — not a flat XOR pass

The load+patch chain is therefore most plausibly **self-contained inside Potassium.dll itself**: a thin external exe calls `LoadLibraryA("Potassium.dll")` (or manually maps it), and Potassium.dll's DllMain shell @ `0x1803D7190` runs the XOR-0xC4 pass over its own `.rdata`, walks PEB for kernel32/ntdll base, FNV-1a-resolves the ≤7 DllMain APIs, then self-injects into the host Roblox process.

## 6. Evidence against an external XOR-C4 IAT resolver

If a separate loader binary did the XOR-C4 decrypt of Potassium.dll's IAT at inject time, it would need:

1. A `0xC4` byte XOR instruction or a `0xC4C4C4C4` dword constant **loaded by code** (not pad) — found ZERO of either
2. A string "Potassium.dll" to load it — ZERO hits
3. Cross-process APIs or a `MapViewOfFile` of the Potassium.dll bytes — present in Decompiler.exe only as `CreateFileMappingFromApp`/`MapViewOfFileFromApp` single-process (for luau-lifter's own bytecode input)

All three negatives are in the same binary. Rejected: Decompiler.exe is not the resolver host.

## 7. Follow-up fork targets (not F173)

The question "who runs the XOR-C4 pass over Potassium.dll's `.rdata`?" has two live candidates:

1. **Potassium.dll's own DllMain shell** (F51 shows 36 inline PEB walks + custom-seed FNV-1a dispatch — the resolver is in-DLL). Walk `0x1803D7190` → first-ref `.rdata` to see the XOR pass. This is already partly covered by F03/F16/F51/F52 in the Potassium-RE corpus.
2. **A separate loader binary that is not in the install snapshot shipped to F173** (e.g., `Potassium.exe` that once existed next to the `Potassium.exe.WebView2\` UserData folder). If the main UI shell is missing from this install copy, the parent should re-check the owner's install tree for `Potassium.exe`, `launcher.exe`, or any other sibling of `Decompiler.exe`.

## 8. Discipline note

Following standing order MEMORY #0 (NIGDY NIE ZGADUJ): I did not fabricate an XOR-C4 loop at some offset to fit the directive's premise. The directive's premise is falsified by the bytes. Reporting the falsification is the correct move. If the parent's model of the loader is wrong, this fork's value is in saying so — not in generating plausible-looking VAs.

---

**F173 done.**
