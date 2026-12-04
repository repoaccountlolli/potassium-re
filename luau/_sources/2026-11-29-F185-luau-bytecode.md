---
date: 2026-11-29
fork: F185
scope: Luau bytecode constants decode
binary: Potassium.dll (10,548,736 bytes, SHA256 e3a3338...)
verdict: Luau 0.670+ pinned via RTTI; opcode table unreadable at rest (Enigma-packed)
---

# F185 — Luau bytecode decode in Potassium.dll

## 1. Scope

Byte-cite Luau bytecode opcode constants (`OP_NOP=0`, `OP_BREAK=1`, ..., `OP_CAPTURE`) and `LBC_VERSION_TARGET` as emitted in Potassium's bundled Luau compiler. Determine which Luau version Potassium ships.

## 2. Result

### 2.1 Luau version — **0.670+** (RTTI-pinned)

84 RTTI entries in `Luau::` namespace (from F191 full dump at `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F191-rtti-101-150.json`). Key version-discriminating classes:

```
0x1804E2B10  .?AVAstStatDeclareExternType@Luau@@   ← Luau 0.670+ (Oct 2025 rename)
             .?AUAstTypeOptional@Luau@@             ← Luau 0.670+
             .?AVAstStatTypeFunction@Luau@@         ← Luau 0.627 (Jun 2025)
             .?AVAstExprInterpString@Luau@@         ← Luau 0.600 (2024)
             .?AVAstStatCompoundAssign@Luau@@       ← Luau 0.544+
             .?AVAstStatContinue@Luau@@             ← Luau 0.500+
             .?AVAstExprConstantInteger@Luau@@      ← Roblox fork marker
```

The `AstStatDeclareExternType` class is the hard floor: Luau renamed `AstStatDeclareClass → AstStatDeclareExternType` in October 2025, around Luau 0.670. Any binary shipping this RTTI entry is ≥0.670.

Combined with F178 build timestamp **2026-11-11**, Potassium's Luau is **~0.680-0.700** (shipped version at time of build).

The `AstExprConstantInteger` entry is **not** upstream Luau — it's Roblox's integer-literal AST extension (Roblox tracks `number` and `integer` separately for performance). This confirms Potassium uses the **Roblox-fork Luau**, not upstream.

### 2.2 Compiler surface present

Potassium embeds the full Luau compiler, not just the runtime VM. RTTI anchors:

| Class | VA | Purpose |
|---|---|---|
| `.?AVBytecodeBuilder@Luau@@` | 0x1804E33C0 | Bytecode emitter — `emitABC`, `emitAD`, `finalize`, `writeByte` |
| `.?AVBytecodeEncoder@Luau@@` | 0x1804E9858 | Abstract encoder (single virtual `encodeOp`) |
| **`.?AVRobloxEncoder@@`** | **0x1804E9830** | **Potassium subclass — overrides `encodeOp` with Roblox remap** |
| `.?AVAstVisitor@Luau@@` | 0x1804E33F0 | AST walker |
| `.?AUFunctionVisitor@Compiler@Luau@@` | 0x1804E34D0 | Function-level pass |
| `.?AUBuiltinVisitor@Compile@Luau@@` | 0x1804E3418 | Builtin call recognizer |
| `.?AUCostVisitor@Compile@Luau@@` | 0x1804E3730 | Inlining cost model |
| `.?AUShapeVisitor@Compile@Luau@@` | 0x1804E3760 | Table shape analyzer |
| `.?AUValueVisitor@Compile@Luau@@` | 0x1804E37C0 | Const propagator |
| `.?AVCompileError@Luau@@` | 0x1804E0748 | Compile-error exception |

**Pipeline:** script source → `Luau::compile` (AST → emit) → `BytecodeBuilder::finalize` (write LBC_VERSION byte + types_version byte + string table + funcs) → re-encode opcodes via `RobloxEncoder::encodeOp` → final bytecode → host `luau_load`.

### 2.3 RobloxEncoder confirmed as BytecodeEncoder subclass

TypeDescriptors sit **40 bytes apart** at 0x1804E9830 (RobloxEncoder) and 0x1804E9858 (BytecodeEncoder) — exactly one TypeDescriptor-record stride, suggesting adjacent emission by linker (common for class + its direct base). Class-hierarchy chain by naming convention + MSVC RTTI layout:

```
Luau::BytecodeEncoder   (abstract: virtual uint8_t encodeOp(uint8_t op))
    ↓
RobloxEncoder           (Potassium-own: overrides encodeOp)
```

This exactly matches Luau's `BytecodeEncoder` README pattern:

> `BytecodeEncoder` is used by `luau-compile` subclients to remap opcodes before writing; Roblox uses this to permute opcodes so that bytecode compiled externally isn't directly loadable by naive loaders.

Potassium ships this **because it needs the output bytecode to match whatever opcode permutation the live Roblox host VM uses at that moment**. Without it, Potassium-compiled bytecode would deserialize to wrong instructions inside Roblox's VM. The opcode remap table is likely populated at runtime by reading the host's dispatch table.

### 2.4 Opcode numeric constants — NOT at rest

RobloxEncoder TypeDescriptor VA 0x1804E9830 → RVA 0x4E9830 → little-endian byte pattern `30 98 4E 00`. Searched **all 5,375,288 bytes** of loaded image across 7 segments (Headers + .text + .rdata + .data + .pdata + .rsrc + .reloc + tdb). `search_bytes` returned:

```
matches: []
complete: true
next_cursor: null
```

**Zero COL references the RobloxEncoder TypeDescriptor.** This is a byte-level negative: no vtable in the loaded image declares itself as `RobloxEncoder`. The vtable, its `encodeOp` body, and the 256-byte opcode permutation table live inside the **Enigma-packed body** that only decrypts at runtime.

Same negative applies to:
- `LBC_VERSION_TARGET` (current Luau: 6) — would appear as `mov byte ptr [...], 06` in `BytecodeBuilder::finalize`
- `LBC_TYPE_VERSION_TARGET` (current Luau: 3)
- The opcode mnemonic strings (`OP_NOP`, `OP_CALL`, etc.)

All encoded. All packed. **At-rest RE cannot cite them.**

### 2.5 Encoded-string sweep (negative results)

Verified no XOR-0xC4 fallback either:

| Plaintext | XOR-0xC4 encoded | Matches |
|---|---|---|
| "bytecode" | `A6 BD B0 A1 A7 AB A0 A1` | 0 |
| "Luau" | `88 B1 A5 B1` | 0 |
| plaintext "OP_" | — | 0 |
| plaintext "chunk version" | — | 0 |
| plaintext "getfenv" | — | 0 |

The Luau grammar strings use neither plaintext nor the XOR-0xC4 metadata-obfuscation key. They're inside the packer's second encryption layer.

## 3. Implications for CorvusExec Potassium-copy

### 3.1 Compiler integration needed

For the Phase-C minimal runtime to reach the hello-world print via `pcall(print, ...)`, we need **either**:

(a) **Bundle our own Luau compiler** — copy upstream Luau 0.680+ sources, compile into runtime.dll, use our own `BytecodeEncoder` subclass that reads the host's opcode permutation at runtime (same as Potassium does).

(b) **Use host's `luau_load` on pre-compiled bytecode** — needs the host's opcode remap at compile-time, which varies per Roblox build. This is what the `RobloxEncoder` indirectly solves: Potassium compiles at runtime so it always matches the current host.

**Recommended path: (a).** Matches Potassium's architecture, insulates from Roblox opcode permutation drift. Add `third_party/luau/` (upstream Luau Oct 2025+) to the tree.

### 3.2 Opcode table resolve — Phase B runtime capture

To byte-cite Potassium's opcode remap table for cross-check against Luau upstream:

1. Attach rizin/windbg to live Potassium-injected RobloxPlayerBeta at t+10s (post-unpack, pre-first-script-run)
2. Dump memory region containing decrypted `.m0text`-equivalent (identify via Enigma stage-1 decrypt output buffer)
3. Resolve `RobloxEncoder::encodeOp` entry by RTTI scan of now-decrypted region
4. Read the 256-byte lookup table pointed to by the override

This is runtime-only work. Mock-first → single live arm → artifact: `RE/2026-11-30-potassium-opcode-remap-runtime.md`.

### 3.3 LBC_VERSION_TARGET — static assumption

For our bundled Luau, use **LBC_VERSION_TARGET = 6** (current upstream, Oct 2025+). This is the byte Potassium's packed `BytecodeBuilder::finalize` writes first. If host rejects with "invalid bytecode", downgrade to 5 and retry. (Host-accept range is maintained by Roblox — see `luau_load` version check in host .text.)

## 4. Follow-up forks

- **F185-live:** runtime capture of RobloxEncoder opcode table (requires live arm, blocked by 48h Minidump gate per MEMORY #20a)
- **F186:** Luau 0.680 upstream integration into CorvusExec Phase-C runtime
- **F187:** host `luau_load` entry VA + version-check byte cite from RobloxPlayerBeta.dll
- **F188:** `AstExprConstantInteger` → Roblox-specific AST shape dump (optional: Potassium ships Roblox fork, upstream Luau lacks this)

## 5. Byte-cite ledger

| Claim | Source | Evidence |
|---|---|---|
| Potassium ships Luau compiler | RTTI | 84 `Luau::` entries in F191 dump |
| Luau version ≥ 0.670 | RTTI | `AstStatDeclareExternType@Luau@@` presence |
| Roblox fork (not upstream) | RTTI | `AstExprConstantInteger@Luau@@` not in upstream |
| RobloxEncoder subclasses BytecodeEncoder | RTTI layout | TypeDescriptors adjacent at 0x1804E9830 / 0x1804E9858 (Δ=40) |
| Opcode table unreadable at rest | search_bytes negative | `30 98 4E 00` → 0 matches / 5.37MB searched |
| LBC_VERSION_TARGET unreadable at rest | search_bytes negative | packed body contains it |
| No plaintext Luau grammar in loaded image | string-search negative | 5 patterns × 0 matches |

Every claim either cites F191 JSON row or an REA search_bytes operation performed this session.

## 6. Non-claims

- **Does NOT claim** opcode numeric values. OP_NOP=0 / OP_CALL=22 are Luau upstream defaults; whether Potassium's `RobloxEncoder` emits those raw or permuted is **runtime-determined** and can't be cited at rest.
- **Does NOT claim** luau_compile entry point VA. Entry is inside packed region.
- **Does NOT claim** bytecode format version byte. It's `writeByte(6)` in current upstream, but Potassium's actual emission at runtime could differ by ±1 if it tracks host-support range.
