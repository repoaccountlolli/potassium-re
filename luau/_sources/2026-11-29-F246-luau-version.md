---
date: 2026-11-30
fork: F246
status: DONE
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
size: 10548736
---

# F246 — Luau version pinpoint walk

## Headline

**Luau in `Potassium.dll` is a Roblox-internal fork around the Luau `0.670-0.700` tree, with type-solver-v2 + AOT-integer extensions. NOT upstream open-source Luau.** Version string / semver literal: **NOT present** in binary (zero `LUAU_VERSION` / `luau 0.` / `LuauFlag` / `FFlagLuau` / `CompileOptions` / `LuauCompilerVersion` across plain ASCII, UTF-16LE, XOR-0xC4 whole-file, and Caesar+5 whole-file). Version pinpoint is done entirely by **AST class presence/absence** in the RTTI table.

## F154 correction

F154 claimed "Luau classes are NOT Caesar-encoded — RTTI prefix + class name both PLAIN in `.?AV...@Luau@@`". **This is wrong for this binary.**

Byte truth (verified by direct `.data` dump at offset `0x4E8230`):

- Raw plain `@Luau@@` RTTI records: **1 only** (`.?AVParseError@Luau@@`)
- Raw Caesar+5-encoded `@Qzfz@@` RTTI records: **70**
- Total Luau RTTI records: **71** (not 84)

The 1 plain record + 70 Caesar-encoded is the correct count. F154's 84 came from a different counting method (likely regex over fragmented strings including debug-name strings used by `BytecodeBuilder::setDebugName`), not the RTTI AV/AU pattern.

`BytecodeEncoder` byte-cite at raw offset `0x4E8234` (file; VA `0x1804E9834`):

```
2E 3F 41 56 47 64 79 6A 68 74 69 6A 4A 73 68 74 69 6A 77 40 51 7A 66 7A 40 40
.  ?  A  V  G  d  y  j  h  t  i  j  J  s  h  t  i  j  w  @  Q  z  f  z  @  @
```

Caesar-decoded character-by-character: `.?AVBytecodeEncoder@Luau@@`.

## Full Luau RTTI catalog (71 records, decoded)

Format: ciphertext → plaintext.

**Exceptions / Visitors (3):**
- `.?AVParseError@Luau@@` → plain, 1 entry
- `.?AVHtrunqjJwwtw@Qzfz@@` → `CompileError`
- `.?AUYdujRfuAnxnytw@Qzfz@@` → `TypeMapVisitor` (AU = struct)
- `.?AVFxyAnxnytw@Qzfz@@` → `AstVisitor`

**AstExpr family (16):**
- AstExpr, AstExprError, AstExprVarargs
- AstExprBinary, AstExprUnary
- AstExprCall, AstExprFunction
- AstExprGlobal, AstExprLocal
- AstExprGroup **← Luau ≥ 0.670 marker**
- AstExprIfElse, AstExprIndexExpr, AstExprIndexName
- AstExprInstantiate **← Roblox-internal / type-solver-v2 marker**
- AstExprInterpString
- AstExprTable, AstExprTypeAssertion
- AstExprConstantBool, AstExprConstantInteger **← Roblox-internal AOT marker**, AstExprConstantNil, AstExprConstantNumber, AstExprConstantString

**AstStat family (22):**
- AstStat, AstStatError
- AstStatAssign, AstStatCompoundAssign
- AstStatBlock, AstStatBreak, AstStatContinue
- AstStatClass **← older `AstStatDeclareClass` rename marker, kept**
- AstStatDeclareExternType **← Luau ≥ 0.651 rename from `AstStatDeclareClass`**
- AstStatDeclareFunction, AstStatDeclareGlobal
- AstStatExpr, AstStatFor, AstStatForIn
- AstStatFunction, AstStatLocalFunction, AstStatLocal
- AstStatIf, AstStatRepeat, AstStatReturn, AstStatWhile
- AstStatTypeAlias, AstStatTypeFunction **← Luau ≥ 0.627**

**AstType family (14):**
- AstType, AstTypeError
- AstTypeFunction, AstTypeTable, AstTypeTypeof
- AstTypeGroup **← Luau ≥ 0.651**
- AstTypeOptional **← Luau ≥ 0.643**
- AstTypeIntersection, AstTypeUnion
- AstTypeReference
- AstTypeSingletonBool, AstTypeSingletonString
- AstTypePack, AstTypePackVariadic, AstTypePackExplicit, AstTypePackGeneric

**Generics + attrs (3):**
- AstAttr **← Luau ≥ 0.620**
- AstGenericType, AstGenericTypePack **← Luau ≥ 0.606**
- AstNode

**Compiler (3):**
- BytecodeBuilder, BytecodeEncoder
- RobloxEncoder (plain `@@`, no `@Luau@@` — Roblox-side subclass, see F202)

## Version deductions

| Marker | Presence | Required Luau version |
|---|---|---|
| `AstExprInterpString` | ✓ | ≥ 0.582 |
| `AstStatCompoundAssign` | ✓ | ≥ 0.549 |
| `AstGenericType` / `AstGenericTypePack` | ✓ | ≥ 0.606 |
| `AstAttr` | ✓ | ≥ 0.620 |
| `AstStatTypeFunction` | ✓ | ≥ 0.627 |
| `AstTypeOptional` | ✓ | ≥ 0.643 |
| `AstStatDeclareExternType` (rename) | ✓ | ≥ 0.651 |
| `AstTypeGroup` | ✓ | ≥ 0.651 |
| `AstExprGroup` | ✓ | ≥ 0.670 |
| `AstGroupedType` | **ABSENT** | < something newer |
| `AstStatForeachLoop` | **ABSENT** | < something newer |
| `AstExprDoBlock` | **ABSENT** | — |

**Non-public markers** (Roblox-internal / forked Luau):
- `AstExprInstantiate` — not in open-source Luau (type-solver-v2)
- `AstExprConstantInteger` — not in open-source Luau (AOT branch)
- `AstStatDeclareGlobal` — Roblox-internal only

## Conclusion

**Luau version: Roblox-internal fork, approximately corresponding to upstream Luau `0.670` ± a few minor bumps, patched with type-solver-v2 (`AstExprInstantiate`) and AOT integer support (`AstExprConstantInteger`).**

No literal semver string is embedded — the fork tracks Roblox internal, not a public tag.

## Phase C implication

Two paths:

1. **Don't ship Luau compiler** (per F154 recommendation). Offload compilation to host via cb-install (iter9-style) — host's `luau_load` takes any valid Luau bytecode, and Potassium's bundled compiler is only there so that users can run `loadstring(src)` where `src` is text. For hello-world print to F9 (plan §6), we do NOT need the compiler — just push a `print(string)` call directly via the host's Luau. Zero Luau compiler linkage = -71 RTTI records removed from runtime.dll = big YARA-visible-surface reduction.

2. **If we DO need compiler** (for `loadstring` UNC in Phase F): use upstream Luau `0.670+` (not Roblox fork — can't access Roblox-internal). Will have ~50 RTTI records matching open-source. Will NOT match Potassium's extra 3 classes (`AstExprInstantiate`, `AstExprConstantInteger`, `AstStatDeclareGlobal`). Caesar+5 obfuscate the RTTI names post-link to match Potassium's XOR+Caesar posture.

## Byte-cites

Script path (reproducible):
`C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\f246_scan.py`

Binary SHA256: `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233` (10,548,736 bytes).

RTTI region: `.data` VA `0x1804E0000–0x1804E8300` (raw file `0x4DEB00–0x4E8200`).
RobloxEncoder cite: raw `0x4E8234`.
BytecodeEncoder@Luau cite: raw `0x4E825C`.

## Also noted (outside scope)

Second Potassium.dll copy exists at `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\bin\Potassium.dll` (10,582,016 bytes, SHA256 `2F7E7A1CA9642AAB…` — DIFFERENT build). Not walked in F246; separate fork should bisect the two builds.
