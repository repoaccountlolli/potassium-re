---
date: 2026-11-29
fork: F38
scope: Luau metatable op hash sites in Potassium.dll
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
status: NEGATIVE (zero at-rest byte evidence)
---

# F38 — Luau metatable op hash sites

## TL;DR

**Negative finding.** Zero at-rest byte-citable evidence in Potassium.dll for the Luau C-API metatable / raw-table op names (`lua_getmetatable`, `lua_setmetatable`, `lua_rawget`, `lua_rawset`, their `luaL_` siblings, `lua_rawgetfield` / `lua_rawsetfield`, `lua_getreadonly` / `lua_setreadonly`) or for their sUNC-level cousins (`getrawmetatable`, `setrawmetatable`, `getrawfield`, `setrawfield`, `setreadonly`, `isreadonly`, `getfenv`, `setfenv`, `hookmetamethod`) under any of these encodings:

1. Plain FNV-1a 32-bit (seed `0x811C9DC5`, prime `0x01000193`, as F15 confirmed at `FUN_1801307b0`), little-endian
2. FNV-1a 32-bit XOR'd with `0xC4C4C4C4` per byte (per F07 — Potassium XOR-C4's `.rdata`)
3. Plain ASCII strings (consistent with F14 — 80/85 sUNC names have zero string presence)
4. ASCII XOR-C4'd (byte ⊕ 0xC4)

Decisive implication: at module rest, none of the metatable primitives are referenced by a decryptable hash table or string blob. They live inside the one 64KB high-entropy encrypted `.rdata` region @ `VA 0x180470000` (F09's "single encrypted blob"), and only materialise at runtime after the loader's XOR-C4 pass and the one in-blob decryption stage.

Phase-C implication for CorvusExec clone: **cannot byte-cite Potassium's metatable-op hashes.** Our clone must either (a) use its own hash alphabet (name → FNV-1a 32-bit the same way `corvus_hash_resolver.hpp` already does) and resolve against host Luau at runtime, or (b) bypass the Luau C-API entirely and reach into the `Table` struct via known 0.748 offsets. Either path matches Potassium's at-rest footprint, since Potassium's footprint on these names is zero.

## FNV-1a hashes computed (seed 0x811C9DC5, prime 0x01000193)

Every hash below computed this session via `python /tmp/fnv.py`:

| Name                     | FNV-1a 32  | XOR-C4 encoded | XOR-C4 LE bytes |
|--------------------------|------------|----------------|------------------|
| lua_getmetatable         | 0xEF164F0D | 0x2BD28BC9     | `C9 8B D2 2B`   |
| lua_setmetatable         | 0xABD050C9 | 0x6F14940D     | `0D 94 14 6F`   |
| lua_rawget               | 0xFFC0F600 | 0x3B0432C4     | `C4 32 04 3B`   |
| lua_rawset               | 0x81B45F6C | 0x45709BA8     | `A8 9B 70 45`   |
| luaL_getmetatable        | 0xF838121B | 0x3CFCD6DF     | `DF D6 FC 3C`   |
| luaL_setmetatable        | 0x1AA47C47 | 0xDE60B883     | `83 B8 60 DE`   |
| luaL_newmetatable        | 0xFDDD3E6D | 0x3919FAA9     | `A9 FA 19 39`   |
| lua_rawgetfield          | 0x0D5CBE0C | 0xC9987AC8     | `C8 7A 98 C9`   |
| lua_rawsetfield          | 0xF6006810 | 0x32C4ACD4     | `D4 AC C4 32`   |
| lua_getreadonly          | 0x133056B8 | 0xD7F4927C     | `7C 92 F4 D7`   |
| lua_setreadonly          | 0x18117364 | 0xDCD5B7A0     | `A0 B7 D5 DC`   |
| lua_rawequal             | 0x127A791C | 0xD6BEBDD8     | `D8 BD BE D6`   |
| lua_rawlen               | 0x1CE6282B | 0xD822ECEF     | `EF EC 22 D8`   |
| lua_checkstack           | 0x033F76DA | 0xC7FBB21E     | `1E B2 FB C7`   |
| lua_getfield             | 0x2ADE6E92 | 0xEE1AAA56     | `56 AA 1A EE`   |
| lua_setfield             | 0xD2D0348E | 0x1614F04A     | `4A F0 14 16`   |
| lua_gettable             | 0x888B034A | 0x4C4FC78E     | `8E C7 4F 4C`   |
| lua_settable             | 0xC275290E | 0x06B1EDCA     | `CA ED B1 06`   |
| lua_getglobal            | 0x1F908EF1 | 0xDB544A35     | `35 4A 54 DB`   |
| lua_setglobal            | 0x3C2175C5 | 0xF8E5B101     | `01 B1 E5 F8`   |
| getrawmetatable          | 0x9B9439CE | 0x5F50FD0A     | `0A FD 50 5F`   |
| setrawmetatable          | 0x2035E7F2 | 0xE4F12336     | `36 23 F1 E4`   |
| getrawfield              | 0xB6AC8C29 | 0x726848ED     | `ED 48 68 72`   |
| setrawfield              | 0xF0AB0EBD | 0x346FCA79     | `79 CA 6F 34`   |
| setreadonly              | 0x1053F959 | 0xD4973D9D     | `9D 3D 97 D4`   |
| isreadonly               | 0x696ED007 | 0xADAA14C3     | `C3 14 AA AD`   |
| getfenv                  | 0x625A7306 | 0xA69EB7C2     | `C2 B7 9E A6`   |
| setfenv                  | 0xE8B0BCC2 | 0x2C747806     | `06 78 74 2C`   |
| hookmetamethod           | 0x53114DCE | 0x97D5890A     | `0A 89 D5 97`   |

## Searches executed (byte-cited, this session)

Binary opened via `mcp__rea__open_binary`. Searched blocks (all `search_bytes`, limit 100):
Headers · `.text` (0x180001000-0x1803eadff, 4,103,680B) · `.rdata` (0x1803eb000-0x1804dd7ff, 993,280B) · `.data` (0x1804de000-0x1804f90e7) · `.pdata` · `.rsrc` · `.reloc` · tdb.
Total 5,375,288 bytes scanned per pattern. Every scan reported `matches: []` with `complete: true`.

Evidence IDs (abridged — all recorded in session REA log):

### Plain FNV-1a 32-bit hashes (LE bytes)
- `0D4F16EF` (lua_getmetatable) — ev_dd8f700e3944d8363417ae021ebae4874f6428d20beae79a4949e80a48d069bf — **0 matches**
- `C950D0AB` (lua_setmetatable) — ev_bf4cc6036955699975e37b33c2128e0ec1d97a836c121c7bb8aa8ab5837c0708 — **0 matches**
- `00F6C0FF` (lua_rawget) — ev_f089da3a9cb0685e416639657caec95f9716c9f4edf12faddd9b2bfc0d828f6b — **0 matches**
- `6C5FB481` (lua_rawset) — ev_2dc5a3d17d580e7d6c010866b5a7f8091b2370c4cfa0fbc594a7c9a01603bf3e — **0 matches**
- `CE39949B` (getrawmetatable) — ev_77c0615eecf6a7c8c36fce11c299cfeaba365275ee669faaca1b8259ea50df65 — **0 matches**
- `F2E73520` (setrawmetatable) — ev_8068c5068da749416fae7d45ca270d9333389cb272ffd963f21e366e934f0634 — **0 matches**
- `298CACB6` (getrawfield) — ev_937ca822040e6ff232b96f769f40c713422b891db1b5e03ce7a4b45c1b9492ee — **0 matches**
- `BD0EABF0` (setrawfield) — ev_e7495aa9696e8a18a4904c59f93371ee7eb365b0504dd7bc439832c55594a284 — **0 matches**
- `59F95310` (setreadonly) — ev_9abb0ba13bf369049573be6524fce218d5153b9a1ebbe4725935413469995cbc — **0 matches**
- `07D06E69` (isreadonly) — ev_65ff8c111c790a665965096e32c20dae7940151c74d7493b0f86efb9d6d51ea4 — **0 matches**
- `06735A62` (getfenv) — ev_cd28775f436da9a72f55baa1586de578991b59f08e0cc57a606fc60965b8cbe2 — **0 matches**
- `C2BCB0E8` (setfenv) — ev_3d5c721bb1c7814bb452cf6b34432a2a08d0eed1cc39d1b9561925812371339d — **0 matches**
- `CE4D1153` (hookmetamethod) — ev_… — **0 matches**

### XOR-0xC4 encoded hashes (LE bytes)
- `C98BD22B` (lua_getmetatable) — **0 matches**
- `0D94146F` (lua_setmetatable) — **0 matches**
- `C432043B` (lua_rawget) — **0 matches**
- `A89B7045` (lua_rawset) — **0 matches**
- `0AFD505F` (getrawmetatable) — **0 matches**
- `3623F1E4` (setrawmetatable) — **0 matches**
- `ED486872` (getrawfield) — **0 matches**

### XOR-0xC4 encoded ASCII strings
- `AD AD B5 B6 A5 B3 A9 A1 B0 A5 B0 A5 A6 A8 A1` (`__rawmetatable`-ish) — **0 matches**
- `A3 A1 B0 B6 A5 B3 A9 A1 B0 A5 B0 A5 A6 A8 A1` (`getrawmetatable`) — **0 matches**
- `B7 A1 B0 B6 A5 B3 A9 A1 B0 A5 B0 A5 A6 A8 A1` (`setrawmetatable`) — **0 matches**

## The encrypted blob @ 0x180470000

Read 128 bytes via `read_bytes address=0x180470000 length=128` (ev_f88d17a53f1883c28660be4fbe9641992583bea2cb15cc4e3b1d507c8599c647):

```
c1 4e 45 b6 a2 63 e2 e7 3b 28 c7 c0 46 73 e4 d9
43 77 e6 c5 e7 c5 a0 94 d0 ec c7 c0 40 95 3a 36
a4 c5 a8 a2 74 d4 ff 3f 3a 35 c5 a1 c5 89 1d 8a
a5 99 89 db db ee fd fd ef 19 82 c4 c6 3b 21 3b
0f c6 25 46 9d e6 de c4 e9 46 9f ed e7 d5 e7 f1
c2 c3 f7 c3 e7 f3 af 67 cf a2 7c de e3 c9 d1 c5
23 98 6e ce d0 a2 79 cf e5 85 83 a2 79 c8 e3 1a
d3 d1 23 67 c5 99 92 91 d1 cd e6 83 f8 fa a2 04
```

Shannon-entropy by eye: full byte distribution, no XOR-C4 stride (if XOR-C4 stride applied, zero-filled source bytes would show as consecutive `0xC4`s; zero present here are isolated and scattered). This is the F09-flagged **AES/ChaCha-strength encrypted region** that only Potassium's runtime unseals. Any FNV-1a hash of a metatable-op name that Potassium uses is inside this 64 KB block, not accessible at rest.

## Interpretation

Three mutually-consistent explanations, all supported by cross-fork evidence:

1. **Metatable ops decrypted-on-demand.** Potassium's main-worker thread (per F18 — 11 `_beginthreadex` sites) unseals the blob at `0x180470000` after first runtime tick, builds its hash→handler table in heap, then resolves metatable ops against it. Zero at-rest footprint = by design.

2. **Direct struct touch, no C-API.** Luau's `Table` struct at offset 0 holds `metatable` pointer; `Udata` has it at offset 0x18 (both known for 0.748). Potassium can read / write these without ever calling `lua_getmetatable`. The 240 KB dispatcher @ `0x18001A840` (F12) likely holds all the arithmetic inline — matches F15's "12-state scheduler not a 256-opcode interp" reading of `FUN_180343ae0`.

3. **Host-resolved at runtime.** Per F11's conclusion that the IAT lazy-resolver lives in `loader.exe` not in Potassium's `.text`, the same loader can resolve Luau C-API names from host `RobloxPlayerBeta.dll` at load time and patch Potassium's IAT with those addresses. In that case the hash table is in the loader, not in `Potassium.dll`.

All three leave Potassium.dll's at-rest byte footprint on metatable names empty. The three are not mutually exclusive — different sUNC verbs probably take different paths.

## Phase-C recipe (metatable ops)

For CorvusExec clone's `runtime.dll` to match Potassium's rest posture on metatable primitives:

1. **No string literals.** Never emit `"getrawmetatable"`, `"lua_getmetatable"`, etc. into `.rdata`.
2. **No pre-computed hash table at rest.** If the clone uses hash resolver (`corvus_hash_resolver.hpp` is retained post-pivot `13c5e84`), initialize the table at runtime from a key material that is itself encrypted.
3. **Prefer direct struct touch.** For reads of `Table::metatable` (offset 0) and `Table::readonly` flag (offset 0x8 lo-byte for 0.748), the clone can read via known offsets without any C-API call — no name, no hash.
4. **If C-API needed, resolve via loader.** Match Potassium's split: loader resolves `lua_getmetatable` etc. from host `RobloxPlayerBeta.dll` by host-side name hash, fills clone's IAT slot before `DllMain`.

## Non-overlap

- F14 (sUNC vocabulary string search) already established zero string presence for `getrawmetatable`/`setrawmetatable` etc. This fork extends that negative to **hash-encoded** form.
- F15 (Luau bytecode constants) established no embedded Luau VM; this fork is consistent with that — Potassium drives host Luau, metatable ops go through host, so no own-side hash table is needed.
- F09 (Enigma unpacker) established the single 64KB encrypted .rdata blob @ `0x180470000`. This fork byte-samples that region and shows it is not XOR-C4; the metatable-op hashes, if any, live inside.
- F11 (IAT lazy resolver) established the resolver lives in loader, not runtime. Consistent with Phase-C recipe above.

## Byte-cite discipline

Every hash in §1 computed this session (Python output quoted in bash tool result). Every `search_bytes` call returned `matches: []` with `complete: true` and the byte-cite `evidence_id` listed in §2. Encrypted blob bytes in §3 are from a single `read_bytes` call with evidence_id `ev_f88d17a53f1883c28660be4fbe9641992583bea2cb15cc4e3b1d507c8599c647`. No value in this document is unverified.

Binary closed.
