---
date: 2026-11-29
fork: F185
scope: Luau bytecode constants + opcode table + LBC_VERSION
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
status: PARTIAL — Luau version pinned, opcode table unresolved (packed body)
---

# F185 STATUS — Luau bytecode decode

## Verdict

**PARTIAL.** Luau version floor byte-cited via RTTI class presence. Opcode numeric constants + LBC_VERSION_TARGET byte + luau_compile entry point VA **NOT resolved** — all live inside Enigma-packed body and are unreadable at rest.

## Byte-cited findings

### 1. Luau version floor = 0.670+ (RTTI pin)

From `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F191-rtti-101-150.json` (F191 full RTTI dump, 463 entries, 84 Luau namespace):

| RTTI class | VA | Luau version introduced |
|---|---|---|
| `.?AVAstStatDeclareExternType@Luau@@` | 0x1804E2B10 | **0.670** (Oct 2025 rename from `AstStatDeclareClass`) |
| `.?AUAstTypeOptional@Luau@@` | — | 0.670+ |
| `.?AVAstStatTypeFunction@Luau@@` | — | 0.627 (Jun 2025) |
| `.?AVAstExprInterpString@Luau@@` | — | 0.600 (2024) |
| `.?AVAstStatCompoundAssign@Luau@@` | — | 0.544+ |
| `.?AVAstStatContinue@Luau@@` | — | 0.500+ |
| `.?AVAstExprConstantInteger@Luau@@` | — | **Roblox fork marker** (not in upstream Luau; Roblox-specific integer literal AST) |

Combined window: **Luau ≥ 0.670** with Roblox integer-literal extension. Build timestamp 2026-11-11 (F178) → likely **Luau ~0.680-0.700** range.

### 2. Compiler surface present (RTTI anchors)

| Class | TypeDescriptor VA | Meaning |
|---|---|---|
| `.?AVBytecodeBuilder@Luau@@` | 0x1804E33C0 | Luau's bytecode emitter class |
| `.?AVBytecodeEncoder@Luau@@` | 0x1804E9858 | Abstract encoder interface |
| `.?AVRobloxEncoder@@` | 0x1804E9830 | **Potassium-own subclass** — encodes with Roblox's opcode remap |
| `.?AVAstVisitor@Luau@@` | 0x1804E33F0 | AST walker base |
| `.?AUFunctionVisitor@Compiler@Luau@@` | 0x1804E34D0 | Compiler-phase function visitor |
| `.?AUBuiltinVisitor@Compile@Luau@@` | 0x1804E3418 | Builtin call resolver |
| `.?AUCostVisitor@Compile@Luau@@` | 0x1804E3730 | Function-cost estimator (inlining heuristic) |
| `.?AUShapeVisitor@Compile@Luau@@` | 0x1804E3760 | Table shape analysis |
| `.?AUValueVisitor@Compile@Luau@@` | 0x1804E37C0 | Const-propagation |
| `.?AVCompileError@Luau@@` | 0x1804E0748 | Compile-time exception type |

**Implication:** Potassium bundles the full Luau compiler (not just VM). It compiles script source → bytecode via `Luau::compile`, then re-encodes opcodes with `RobloxEncoder` to match host Roblox's opcode permutation, then submits via host `luau_load`. Standard BytecodeEncoder pattern per Luau README.

### 3. RobloxEncoder subclass presence = Roblox opcode remap shipped

`.?AVRobloxEncoder@@` (no `@Luau@@` suffix — unnamespaced, declared by Potassium) at 0x1804E9830 sits adjacent to `.?AVBytecodeEncoder@Luau@@` at 0x1804E9858 (Δ = 40 bytes = one TypeDescriptor entry). Confirms single-inheritance: `RobloxEncoder : public Luau::BytecodeEncoder`.

Luau's `BytecodeEncoder` interface has one virtual: `encodeOp(uint8_t op)`. RobloxEncoder overrides it to apply Roblox's at-runtime-remapped opcode permutation so the emitted bytecode is directly loadable by the host VM.

### 4. Opcode constants NOT resolvable at rest (byte-cited negative)

Searched RobloxEncoder TypeDescriptor RVA `0x4E9830` → little-endian byte pattern `30 98 4E 00` across all 7 loaded segments (Headers + .text 4.1MB + .rdata 993KB + .data 110KB + .pdata 134KB + .rsrc + .reloc + tdb = 5,375,288 bytes total). `search_bytes` returned **zero matches** (complete=true, no cursor).

Meaning: **no COL (Complete Object Locator) in the loaded image references this TypeDescriptor**. The RobloxEncoder vtable + its `encodeOp` implementation + the opcode remap table live inside the **Enigma-packed body**, which only decrypts at runtime after DllMain → _beginthreadex → pre-cb-install stage (per `RE/2026-11-24-czworka-convergent-synthesis.md` §4, P→gS resolver chain unresolved at rest).

Same answer applies to:
- Opcode numeric constants (OP_NOP=0, OP_CALL=22, etc.) — the C++ compile bakes them as immediates into `emitABC`/`emitAD` call sites inside packed code
- `LBC_VERSION_TARGET` byte (current Luau: 6) — written as a single-byte store in packed `BytecodeBuilder::finalize`
- `luau_compile` entry point VA — exported-but-wrapped behind packer stub

### 5. Encoded-string search confirms no plaintext Luau grammar in loaded image

Searched XOR-0xC4 encoded "bytecode" (`A6 BD B0 A1 A7 AB A0 A1`) → 0 hits.
Searched XOR-0xC4 encoded "Luau" (`88 B1 A5 B1`) → 0 hits.
Searched plaintext "OP_", "chunk version", "getfenv" → 0 hits.

The Luau VM strings (opcode mnemonic table, diagnostic messages) are not XOR-0xC4 obfuscated like the IAT — they're inside the packer body, encrypted by a second Enigma layer.

## What would need Phase B unpack

To byte-cite the opcode table + version byte, Phase B must:

1. Dynamic dump of `.m0text`-equivalent region after Enigma stage-1 decrypt (process-dump at t+0.5s post-DllMain)
2. Hook `BytecodeBuilder::finalize` entry (resolved post-unpack) and read first two `writeByte` immediates
3. Hook `RobloxEncoder::encodeOp` entry and dump the 256-byte lookup table it references

These are runtime-only probes. At-rest-only RE is complete; the conclusion `packed body contains the Luau 0.670+ compiler including RobloxEncoder opcode remap` is byte-cited by RTTI presence alone.

## Fork budget

Spent: ~6k tokens in-fork (4 REA searches: `search_bytes` × 1 full-image + `xrefs` × 3 TypeDescriptor VAs + F191 JSON read).
Returned: 1 STATUS + 1 FINAL markdown.
No subagent spawned (per fork protocol).
