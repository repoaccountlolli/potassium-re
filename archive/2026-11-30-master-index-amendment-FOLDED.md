---
date: 2026-11-30
kind: amendment
amends: 2026-11-29-master-index.md
scope: three post-F212 updates (F268 F292 F274) + build A/B catalog
---

# Master index — 2026-11-30 amendment

F212 shipped the full 20-section master-index at `2026-11-29-master-index.md`. Three forks landed after it. This amendment patches those sections.

## §2.1 extension — XOR-C4 covers entire vftable+COL (F274 §2.3, §11)

Prior wording ("every vtable slot pointer in `.rdata` stored XOR-C4") was too soft. F274 byte-cites:

- **Each vftable on disk is entirely XOR-0xC4**: `vftable[-8]` COL back-pointer, `vftable[0]` destructor, `vftable[1..N]` all virtual methods. All decode to `.text` VAs after XOR.
- **COL itself (24 bytes)** XOR-C4'd. Decoded fields: signature=1 (64-bit), pTypeDescriptor_RVA, pClassHierarchyDescriptor_RVA, pSelf_RVA — all resolve cleanly for 10 walked classes.
- **TD vftable ptr `0x180435B78`** stays plain; **TD name field is Caesar+5** (orthogonal layer).

Phase C action: loader must patch vftables+COLs in-place at DllMain or TLS CB before any virtual dispatch. YARA rule keyed on COL fingerprint (`01 00 00 00 00 00 00 00 ... <TD_RVA>`) misses Potassium and must miss CorvusExec.

## §4.6 NEW — Luau fork AST class catalog (F274 §1, §5, §8)

| Class | TD VA | vftable VA | ctor-site VA | role |
|---|---|---|---|---|
| AstExprConstantInteger | 0x1804E2308 | 0x180480750 | 0x180152ACC | int64 literal |
| AstExprInstantiate | 0x1804E2398 | 0x180480570 | 0x1801520AF | generic instantiate |
| AstTypeOptional | 0x1804E2538 | 0x180480780 | 0x1801467D9 | `T?` type expr |
| AstStatDeclareExternType | 0x1804E2500 | 0x1804806F0 | 0x18013E716 | post-rename form |
| AstStatClass | 0x1804E2BD8 | 0x180480A20 | 0x18013B3C0 | pre-rename form |

- Both AstStatClass + AstStatDeclareExternType present → binary built in Oct-2025 Luau-rename transition window.
- Each class has **exactly 1 ctor xref** in 4MB `.text` → parser is a single ~96KB function in `0x18013B000..0x180153000`.
- 5-slot AstNode-descendant vftable shape: `{dtor_unique, 0x1800C27F0 visit, 0x1801186D0 default_noop ×3}`.
- Luau total: **71 RTTI records**, ≥60 upstream + 5 fork.
- Phase C: can bundle plain upstream Luau 0.670 — our runtime consumes already-compiled bytecode, parser-side fork classes don't matter. Only the AOT type-check precision is lost.

## §10.1 rewritten — Outer Potassium.exe IS the sole injector (F292)

Prior ("Rust injector module present; actual injection primitives NOT visible") undercalled. Byte-cited verdict:

- 3 shipped binaries only: `Potassium.exe` 28.5 MB (outer Tauri), `bin\Potassium.dll` 10.5 MB (runtime payload), `bin\Decompiler.exe` 2.79 MB (luau-lifter). No separate injector.exe/mapper.exe.
- `src\injector.rs` source-path leak at outer EXE `0x0157975x..` → Rust module compiled into outer.
- Static IAT in outer: `OpenProcess`, `CreateToolhelp32Snapshot`, `Process32First/NextW`, `CreateEventW`, `GetProcAddress`, `LoadLibraryA/W`, `DuplicateHandle`, `GetModuleHandleW`, `GetModuleFileNameW`, `CreateProcessW`. 
- **ABSENT from static IAT**: `WriteProcessMemory`, `VirtualAllocEx`, `VirtualProtectEx`, `CreateRemoteThread`, `NtCreateThreadEx`, `QueueUserAPC`, any `Nt*` process-write surface → **dynamically resolved via GetProcAddress + LoadLibraryW**.
- ntdll static IAT: ONLY 3 APIs (`NtCreateKeyedEvent`/`NtReleaseKeyedEvent`/`NtWaitForKeyedEvent` via api-ms-win-core-synch-l1-2-0).
- Target string `RobloxPlayerBeta.exe` plain ASCII @ `0x015797A4`. `ROBLOX_singletonEvent` plain ASCII @ `0x01486C34`.
- Singleton pattern: `CreateEventW("ROBLOX_singletonEvent")` — `ERROR_ALREADY_EXISTS` = Roblox-running detection; held handle = multi-instance block.

Phase C mandate: fold Rust injector into `corvus_external` (one `src/injector.rs` module, not a separate exe). Dynamic-resolve all process-write primitives via GetProcAddress. Zero process-target vocabulary in `runtime.dll`.

## §10.2 DELETED — F232 "inner 14.5 MB mapper" REFUTED (F268)

Master-index §10.2 ("Inner 14.5 MB Defender-blocked loader") is false. F268 enumerated both install dirs (`...CorvusExec\OpXOyuApWKTlFzrV\` and `...Downloads\OpXOyuApWKTlFzrV (1)\`) — the 14.5 MB file simply does not exist. Only the 3 binaries listed in §10.1 are present.

F232's Defender flag was almost certainly on outer `Potassium.exe` (Rust injector compiled in) or on `Potassium.dll` at drop-time — not on a non-existent separate component.

Prior references to "inner Defender-blocked loader" throughout the index chain = retire.

## §21 NEW — Build A vs Build B catalog (F268 §1, F274 header, F292 §1)

Two distinct `Potassium.dll` builds on disk:

| Label | Path | Size | SHA256-16 | Notes |
|---|---|---|---|---|
| Build A | `...CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll` | 10,548,736 | `e3a333838daa64d2…` | Nov 12 era, all F01-F212 cite this |
| Build B | `...Downloads\OpXOyuApWKTlFzrV (1)\bin\Potassium.dll` | 10,582,016 | `2f7e7a1ca9642aab…` | Nov 29, +33,280 B vs A |

F292 confirms **both DLLs have zero process-target vocabulary** (identical zero-hit counts) — delta is internal-only. Outer `Potassium.exe` (SHA `f598bb944f5b8317…`, 28.5 MB) ships only with install (1)\.

Phase B diff candidate (deferred): what the 33 KB growth adds. Could be new UNC fn, new RTTI, new blob.

## §17 Plan deltas — additions beyond F212

### §1 — no §1 changes beyond F212's own correction block.

### §2 — PE posture additions
- **Caesar+5 + XOR-C4 are orthogonal.** Both apply; Caesar on TD name field only, XOR-C4 on COL + full vftable + all `.rdata` metadata directories.
- **Phase C must apply BOTH** at post-link time. Cannot skip either.

### §3 — Phase C architectural split corrected
- **Loader ≡ outer Tauri EXE**, not a separate 14.5 MB sidecar. `corvus_external/` already follows this model (Tauri 2.x Rust shell).
- Runtime DLL stays pure payload — 0 process-target vocabulary, 0 injection APIs (not even via GetProcAddress at IAT level).
- Injection primitives live in `corvus_external/src/injector.rs` only, dynamically resolved.

### §5 — Luau integration shortcut
- CorvusExec can bundle **plain upstream Luau 0.670**, not the Roblox fork. We consume already-compiled bytecode; parser-side fork classes are not needed. Confirmed by F274 §11.

## Stop

This is a patch doc only. The F212 master-index at `2026-11-29-master-index.md` stands; read it first, then apply these three patches mentally before acting.
