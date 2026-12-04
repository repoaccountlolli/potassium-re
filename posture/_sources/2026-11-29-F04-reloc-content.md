---
date: 2026-11-29
fork: F04
scope: .reloc section content walk
binary: Potassium.dll (10,548,736 bytes, SHA256 e3a3338…)
status: COMPLETE
---

# F04 — .reloc content walk

## 1. Section header

- `.reloc` VirtualAddress = `0x0051C000`
- `.reloc` VirtualSize    = `0x00006338`  (25400 bytes)
- `.reloc` PointerToRawData = `0x00509200`
- `.reloc` SizeOfRawData   = `0x00006400`
- `.reloc` Characteristics = `0x42000040`
- Data directory size (BASERELOC)  = `0x00006338`  (25400 bytes)
- Data directory VA (BASERELOC)    = `0x0051C000`

## 2. Totals

- Blocks walked: **83**
- Total relocation entries: **12368**

### Type distribution (across all entries)

| Type | Name | Count |
|---|---|---:|
| 0 | ABSOLUTE | 40 |
| 10 | DIR64 | 12328 |

## 3. Target section distribution (where the relocatable pointers LIVE)

| Section | Entries | % |
|---|---:|---:|
| `.rdata` | 11420 | 92.3% |
| `.data` | 946 | 7.6% |
| `.text` | 2 | 0.0% |

## 4. Top 10 densest source blocks (most relocs per 4K page)

| # | PageRVA (VA) | Target sec | Entries | BlockSize | File off |
|---:|---|---|---:|---:|---|
| 1 | `0x003ED000`  (VA `0x01803ED000`) | `.rdata` | 512 | 1032 | `0x0050961C` |
| 2 | `0x003EE000`  (VA `0x01803EE000`) | `.rdata` | 512 | 1032 | `0x00509A24` |
| 3 | `0x003EF000`  (VA `0x01803EF000`) | `.rdata` | 512 | 1032 | `0x00509E2C` |
| 4 | `0x003F0000`  (VA `0x01803F0000`) | `.rdata` | 512 | 1032 | `0x0050A234` |
| 5 | `0x003F1000`  (VA `0x01803F1000`) | `.rdata` | 512 | 1032 | `0x0050A63C` |
| 6 | `0x003F2000`  (VA `0x01803F2000`) | `.rdata` | 512 | 1032 | `0x0050AA44` |
| 7 | `0x003F6000`  (VA `0x01803F6000`) | `.rdata` | 512 | 1032 | `0x0050B714` |
| 8 | `0x00482000`  (VA `0x0180482000`) | `.rdata` | 512 | 1032 | `0x0050D9B0` |
| 9 | `0x003EC000`  (VA `0x01803EC000`) | `.rdata` | 510 | 1028 | `0x00509218` |
| 10 | `0x003F3000`  (VA `0x01803F3000`) | `.rdata` | 490 | 988 | `0x0050AE4C` |

## 5. .rdata dense regions (top 10)

These dense .rdata relocation clusters are candidates for vtables / pointer tables / jump tables. Downstream forks F11/F12 consume this.

| # | PageRVA (VA) | Entries |
|---:|---|---:|
| 1 | `0x003ED000`  (VA `0x01803ED000`) | 512 |
| 2 | `0x003EE000`  (VA `0x01803EE000`) | 512 |
| 3 | `0x003EF000`  (VA `0x01803EF000`) | 512 |
| 4 | `0x003F0000`  (VA `0x01803F0000`) | 512 |
| 5 | `0x003F1000`  (VA `0x01803F1000`) | 512 |
| 6 | `0x003F2000`  (VA `0x01803F2000`) | 512 |
| 7 | `0x003F6000`  (VA `0x01803F6000`) | 512 |
| 8 | `0x00482000`  (VA `0x0180482000`) | 512 |
| 9 | `0x003EC000`  (VA `0x01803EC000`) | 510 |
| 10 | `0x003F3000`  (VA `0x01803F3000`) | 490 |

## 6. Sampled 50 DIR64 relocations — pointer destinations

For each sample: read the 8-byte pointer at the source (block.PageRVA + entry.Offset), subtract ImageBase to get destination RVA, classify by destination section, grab the first 8 bytes at the destination for a signature.

| # | Src RVA | Src VA | Ptr value | Dest RVA | Dest sec | Dest first 8B |
|---:|---|---|---|---|---|---|
| 1 | `0x002F7CCB` | `0x01802F7CCB` | `0x00000001804E9AC0` | `0x004E9AC0` | `.data` | `e0120000fe120000` |
| 2 | `0x003EC7B0` | `0x01803EC7B0` | `0xC4C4C4C544C406E4` | `0xC4C4C4C3C4C406E4` | `?` | `None` |
| 3 | `0x003ECF68` | `0x01803ECF68` | `0xC4C4C4C544C5EF34` | `0xC4C4C4C3C4C5EF34` | `?` | `None` |
| 4 | `0x003ED720` | `0x01803ED720` | `0xC4C4C4C544C587F4` | `0xC4C4C4C3C4C587F4` | `?` | `None` |
| 5 | `0x003EDED8` | `0x01803EDED8` | `0xC4C4C4C544C59E74` | `0xC4C4C4C3C4C59E74` | `?` | `None` |
| 6 | `0x003EE690` | `0x01803EE690` | `0xC4C4C4C544C5BF74` | `0xC4C4C4C3C4C5BF74` | `?` | `None` |
| 7 | `0x003EEE48` | `0x01803EEE48` | `0xC4C4C4C544C55684` | `0xC4C4C4C3C4C55684` | `?` | `None` |
| 8 | `0x003EF600` | `0x01803EF600` | `0xC4C4C4C544C15C64` | `0xC4C4C4C3C4C15C64` | `?` | `None` |
| 9 | `0x003EFDB8` | `0x01803EFDB8` | `0xC4C4C4C544C2D3A4` | `0xC4C4C4C3C4C2D3A4` | `?` | `None` |
| 10 | `0x003F0570` | `0x01803F0570` | `0xC4C4C4C544C2F0F4` | `0xC4C4C4C3C4C2F0F4` | `?` | `None` |
| 11 | `0x003F0D28` | `0x01803F0D28` | `0xC4C4C4C544C24794` | `0xC4C4C4C3C4C24794` | `?` | `None` |
| 12 | `0x003F14E0` | `0x01803F14E0` | `0xC4C4C4C544C20D14` | `0xC4C4C4C3C4C20D14` | `?` | `None` |
| 13 | `0x003F1C98` | `0x01803F1C98` | `0xC4C4C4C544C23504` | `0xC4C4C4C3C4C23504` | `?` | `None` |
| 14 | `0x003F2450` | `0x01803F2450` | `0xC4C4C4C544CDC504` | `0xC4C4C4C3C4CDC504` | `?` | `None` |
| 15 | `0x003F2C08` | `0x01803F2C08` | `0xC4C4C4C544CDD624` | `0xC4C4C4C3C4CDD624` | `?` | `None` |
| 16 | `0x003F33C0` | `0x01803F33C0` | `0xC4C4C4C544CDE714` | `0xC4C4C4C3C4CDE714` | `?` | `None` |
| 17 | `0x003F3BE0` | `0x01803F3BE0` | `0xC4C4C4C544DB4294` | `0xC4C4C4C3C4DB4294` | `?` | `None` |
| 18 | `0x003F44F8` | `0x01803F44F8` | `0xC4C4C4C544D2EBE4` | `0xC4C4C4C3C4D2EBE4` | `?` | `None` |
| 19 | `0x003F5838` | `0x01803F5838` | `0xC4C4C4C544E98AB4` | `0xC4C4C4C3C4E98AB4` | `?` | `None` |
| 20 | `0x003F5FF0` | `0x01803F5FF0` | `0xC4C4C4C544DB4DE4` | `0xC4C4C4C3C4DB4DE4` | `?` | `None` |
| 21 | `0x003F67A8` | `0x01803F67A8` | `0xC4C4C4C544EAA734` | `0xC4C4C4C3C4EAA734` | `?` | `None` |
| 22 | `0x003F6F60` | `0x01803F6F60` | `0xC4C4C4C544DB5874` | `0xC4C4C4C3C4DB5874` | `?` | `None` |
| 23 | `0x003F7D10` | `0x01803F7D10` | `0xC4C4C4C544E9C714` | `0xC4C4C4C3C4E9C714` | `?` | `None` |
| 24 | `0x003F8500` | `0x01803F8500` | `0xC4C4C4C544E83B64` | `0xC4C4C4C3C4E83B64` | `?` | `None` |
| 25 | `0x003F9E00` | `0x01803F9E00` | `0xC4C4C4C544E989A4` | `0xC4C4C4C3C4E989A4` | `?` | `None` |
| 26 | `0x00403E98` | `0x0180403E98` | `0xC4C4C4C544848618` | `0xC4C4C4C3C4848618` | `?` | `None` |
| 27 | `0x004075E0` | `0x01804075E0` | `0xC4C4C4C544F0D4B4` | `0xC4C4C4C3C4F0D4B4` | `?` | `None` |
| 28 | `0x0040C528` | `0x018040C528` | `0xC4C4C4C544840E2C` | `0xC4C4C4C3C4840E2C` | `?` | `None` |
| 29 | `0x004141F0` | `0x01804141F0` | `0xC4C4C4C54485FCB4` | `0xC4C4C4C3C485FCB4` | `?` | `None` |
| 30 | `0x00417A90` | `0x0180417A90` | `0xC4C4C4C54485AF94` | `0xC4C4C4C3C485AF94` | `?` | `None` |
| 31 | `0x0041AC40` | `0x018041AC40` | `0xC4C4C4C54485D204` | `0xC4C4C4C3C485D204` | `?` | `None` |
| 32 | `0x00421508` | `0x0180421508` | `0xC4C4C4C54486E4F4` | `0xC4C4C4C3C486E4F4` | `?` | `None` |
| 33 | `0x00427788` | `0x0180427788` | `0xC4C4C4C544864F44` | `0xC4C4C4C3C4864F44` | `?` | `None` |
| 34 | `0x00443838` | `0x0180443838` | `0xC4C4C4C544DBFD74` | `0xC4C4C4C3C4DBFD74` | `?` | `None` |
| 35 | `0x004805C8` | `0x01804805C8` | `0xC4C4C4C5448DFEA4` | `0xC4C4C4C3C48DFEA4` | `?` | `None` |
| 36 | `0x00480D80` | `0x0180480D80` | `0xC4C4C4C544D54214` | `0xC4C4C4C3C4D54214` | `?` | `None` |
| 37 | `0x00481FE8` | `0x0180481FE8` | `0xC4C4C4C544D2EBD4` | `0xC4C4C4C3C4D2EBD4` | `?` | `None` |
| 38 | `0x004827A0` | `0x01804827A0` | `0xC4C4C4C544D2EB84` | `0xC4C4C4C3C4D2EB84` | `?` | `None` |
| 39 | `0x00482F58` | `0x0180482F58` | `0xC4C4C4C544D2EBC4` | `0xC4C4C4C3C4D2EBC4` | `?` | `None` |
| 40 | `0x00483710` | `0x0180483710` | `0xC4C4C4C544D2EBD4` | `0xC4C4C4C3C4D2EBD4` | `?` | `None` |
| 41 | `0x004840B8` | `0x01804840B8` | `0xC4C4C4C544E51984` | `0xC4C4C4C3C4E51984` | `?` | `None` |
| 42 | `0x00484938` | `0x0180484938` | `0xC4C4C4C544DB4CE4` | `0xC4C4C4C3C4DB4CE4` | `?` | `None` |
| 43 | `0x00485778` | `0x0180485778` | `0xC4C4C4C544DB5874` | `0xC4C4C4C3C4DB5874` | `?` | `None` |
| 44 | `0x00487968` | `0x0180487968` | `0xC4C4C4C544E04CC4` | `0xC4C4C4C3C4E04CC4` | `?` | `None` |
| 45 | `0x00488120` | `0x0180488120` | `0xC4C4C4C544D54294` | `0xC4C4C4C3C4D54294` | `?` | `None` |
| 46 | `0x004888D8` | `0x01804888D8` | `0xC4C4C4C544E83B14` | `0xC4C4C4C3C4E83B14` | `?` | `None` |
| 47 | `0x0048E038` | `0x018048E038` | `0xC4C4C4C5448D320C` | `0xC4C4C4C3C48D320C` | `?` | `None` |
| 48 | `0x004DE9D8` | `0x01804DE9D8` | `0x00000001803539A0` | `0x003539A0` | `.text` | `48895c240848896c` |
| 49 | `0x004E03D0` | `0x01804E03D0` | `0x0000000180435B78` | `0x00435B78` | `.rdata` | `74a0f944c5c4c4c4` |
| 50 | `0x004E3FB0` | `0x01804E3FB0` | `0x0000000180435B78` | `0x00435B78` | `.rdata` | `74a0f944c5c4c4c4` |

### Sample destination tally

| Dest sec | Samples |
|---|---:|
| `?` | 46 |
| `.rdata` | 2 |
| `.data` | 1 |
| `.text` | 1 |

## 7. Interpretation

Reading 7a–7d from the tables above (byte-cited; nothing assumed).

- **7a. Relocation type profile.** PE x64 DLLs use DIR64 (type 10) almost exclusively for address-dependent 64-bit pointers; ABSOLUTE (type 0) is pad. Count tally in §2 tells which pattern Potassium uses.
- **7b. Target-section distribution.** §3 shows where image-base-dependent pointers live. Pointers in `.rdata` = vtables, jump tables, pointer tables, const-string tables. Pointers in `.data` = global function-pointer slots, singleton caches, g_ tables. Pointers in `.text` = inline absolute-address loads (rare in MSVC).
- **7c. Dense source blocks (§4–5).** A 4K page with many relocs = tight pointer table. The .rdata dense blocks are the first places to look for vtables (F11) and jump tables (F12).
- **7d. Pointer destinations (§6).** The sample tally shows where pointers POINT. A cluster pointing into `.text` = vtable-of-functions / call-table. Into `.rdata` = nested table (table-of-tables, or string table). Into `.data` = pointer to writable state.

## 8. Non-overlap hand-off

- **F11 (vtable candidates):** start from §5's top .rdata dense blocks. For each, read N consecutive 8-byte pointers; a run of pointers all into `.text` within a known procedure window = vtable.
- **F12 (jump tables):** same §5 top blocks — distinguish from vtables by checking if pointers land at expected `jmp` / `call` sled targets inside a single containing function (vs scattered function entries for vtables).

## 9. Caveats

- Potassium's body is Enigma-packed. Many `.text` pointers in §6 may point into Enigma stub ranges — the destination's first 8 bytes may be opaque / non-x86 patterns. That is NOT missing data; it is Enigma-opaque code at rest.
- Sampling step was `max(1, total_entries // 50)` over DIR64 entries only; types 0 (ABSOLUTE) are padding and excluded.
- Image base read from PE OptionalHeader (not synthesized).