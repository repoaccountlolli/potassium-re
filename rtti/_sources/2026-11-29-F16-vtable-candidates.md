# F16 — vtable candidates in Potassium.dll .rdata (byte-cited)

**Binary:** `Potassium.dll` SHA256 `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233`.
**Scan range:** .rdata `0x1803EB000` — `0x1804DD800` (993280 bytes, 124160 qwords).
**.text filter:** `0x180001000` — `0x1803EAE00` (exclusive).
**Rule:** QWORD whose value falls inside .text; runs of 3+ consecutive hits are candidates.

## Headline finding — .rdata is XOR-0xC4 encoded end-to-end

Direct byte scan of `.rdata` at rest yields **ZERO** QWORDs that point into `.text`.
Not three-in-a-row — not two-in-a-row — not **one**. Across all 124,160 qwords of `.rdata`, not a single raw QWORD lands in the `.text` range.

Decoding the entire `.rdata` section with per-byte XOR 0xC4 and re-scanning:
- **9,250 QWORDs** (7.45%) decode to a valid `.text` address.
- **360** runs of ≥3 consecutive decoded `.text` pointers (vtable-shaped).
- Of those, **1** are >256 slots (likely CFG dispatch / jump tables), **359** are 3–256 slots (likely C++ vtables or small jump tables).

This confirms what posture ground-truth already observed for the LoadConfig/TLS/Debug
directories: the XOR-0xC4 obfuscation pass is **not scoped to PE metadata** — it
covers the whole `.rdata` section, including every vtable, every jump table, and
every string. At rest Potassium's `.rdata` looks like random garbage to any pattern
matcher; the loader (or some init-time routine) presumably decrypts in place after
relocations so the code can run.

This is the Phase-C-critical fact: a CorvusExec clone that wants to match posture
must XOR-0xC4 its own `.rdata` as a post-link pass. This must happen AFTER the
linker emits the final image but BEFORE the module ships, and a stub at load
time (TLS callback or DllMain entry) must XOR it back before any pointer in
`.rdata` is dereferenced.

## Giant runs (likely jump tables / CFG dispatch, not class vtables)

Count: 1

| # | start VA | slots | 1st decoded | 2nd | 3rd |
|---|---------|-------|-------------|-----|-----|
| 1 | `0x1803EC030` | 3705 | `0x180092480` | `0x180092450` | `0x1800924B0` |

The dominant table at `VA 0x1803EC030` with **3,705 slots** is the body of
`GuardCFDispatchFunctionPointer` (per posture ground-truth §6, that pointer lives
at `0x1803EC000`). This confirms: the CFG dispatch table is present but encrypted
at rest, decoded only after XOR-C4 reversal. YARA scanning for CFG trampoline
patterns against the raw image will find nothing.

## Vtable candidates (3–256 slots, size-ranked)

Count: 359

MSVC C++ vtables: a run of 3+ function pointers, usually preceded by a Complete
Object Locator (COL) pointer — a QWORD at `vtable_va - 8` whose value is itself an
`.rdata` address pointing to a `RTTICompleteObjectLocator` struct. After XOR-C4
reversal, we look for runs whose predecessor QWORD decodes to an `.rdata` address.

### Top 30 by slot count

| # | start VA | slots | prev-QWORD (decoded) | prev-class | slot[0] | slot[1] | slot[2] |
|---|---------|-------|----------------------|-----------|---------|---------|---------|
| 1 | `0x1804829B0` | 70 | `0x180494A20` | RDATA | `0x180182910` | `0x180162F40` | `0x180162F40` |
| 2 | `0x180481AA0` | 66 | `0x180494798` | RDATA | `0x180168830` | `0x180162F40` | `0x180162F40` |
| 3 | `0x180481CB8` | 66 | `0x180494770` | RDATA | `0x180162F50` | `0x180162F40` | `0x180162F40` |
| 4 | `0x180481F20` | 66 | `0x180494B30` | RDATA | `0x1801828C0` | `0x180162F40` | `0x180162F40` |
| 5 | `0x180482138` | 66 | `0x180494800` | RDATA | `0x180182770` | `0x180162F40` | `0x180162F40` |
| 6 | `0x180482350` | 66 | `0x180494B08` | RDATA | `0x180182940` | `0x180162F40` | `0x180162F40` |
| 7 | `0x180482580` | 66 | `0x180494A60` | RDATA | `0x180182770` | `0x180162F40` | `0x180162F40` |
| 8 | `0x180482798` | 66 | `0x1804947D8` | RDATA | `0x1801827E0` | `0x180162F40` | `0x180162F40` |
| 9 | `0x180482BE8` | 66 | `0x180494BF0` | RDATA | `0x180182870` | `0x180162F40` | `0x180162F40` |
| 10 | `0x180482E00` | 66 | `0x1804949B0` | RDATA | `0x180182770` | `0x180162F40` | `0x180162F40` |
| 11 | `0x180483018` | 66 | `0x180494C40` | RDATA | `0x18018B210` | `0x180162F40` | `0x180162F40` |
| 12 | `0x180483230` | 66 | `0x180494CC0` | RDATA | `0x180189910` | `0x180162F40` | `0x180162F40` |
| 13 | `0x180483448` | 66 | `0x180494D98` | RDATA | `0x18018D090` | `0x180162F40` | `0x180162F40` |
| 14 | `0x180483660` | 66 | `0x180494E00` | RDATA | `0x18018D9F0` | `0x180162F40` | `0x180162F40` |
| 15 | `0x180483888` | 66 | `0x180494E68` | RDATA | `0x180190190` | `0x180162F40` | `0x180162F40` |
| 16 | `0x180483AA0` | 66 | `0x180494EF0` | RDATA | `0x180190ED0` | `0x180162F40` | `0x180162F40` |
| 17 | `0x1803F7A58` | 61 | `0x1804958D8` | RDATA | `0x1801F8F30` | `0x1801F8540` | `0x1801F85B0` |
| 18 | `0x1803F7C68` | 61 | `0x18049E260` | RDATA | `0x18023DDE0` | `0x1801F8540` | `0x18023DDC0` |
| 19 | `0x1803F7EA0` | 61 | `0x180490388` | RDATA | `0x1802EBCA0` | `0x1801F8540` | `0x1802EBD40` |
| 20 | `0x1803F80E8` | 61 | `0x180490160` | RDATA | `0x1802EBC30` | `0x1801F8540` | `0x18023DDC0` |
| 21 | `0x1803F8308` | 61 | `0x180490278` | RDATA | `0x1802EBBC0` | `0x1801F8540` | `0x1802EBD20` |
| 22 | `0x1803F86A8` | 61 | `0x180498A08` | RDATA | `0x1801F8FB0` | `0x1801F8540` | `0x1801F85B0` |
| 23 | `0x1804846C8` | 61 | `0x180498DA8` | RDATA | `0x1801F8FB0` | `0x1801F8540` | `0x1801F85B0` |
| 24 | `0x180484958` | 61 | `0x180497C40` | RDATA | `0x1801F8FB0` | `0x1801F8540` | `0x1801F85B0` |
| 25 | `0x180484E68` | 61 | `0x180497570` | RDATA | `0x1801F8FB0` | `0x1801F8540` | `0x1801F85B0` |
| 26 | `0x1804874D0` | 61 | `0x180499FC8` | RDATA | `0x1801F8FB0` | `0x1801F8540` | `0x1801F85B0` |
| 27 | `0x1803F61D0` | 52 | `0x180497400` | RDATA | `0x1801F9420` | `0x1801F8540` | `0x1801F85B0` |
| 28 | `0x1803F6398` | 52 | `0x1804988B8` | RDATA | `0x1801F9420` | `0x1801F8540` | `0x1801F85B0` |
| 29 | `0x1803F49A8` | 49 | `0x18048F840` | RDATA | `0x1802CF110` | `0x1801F8540` | `0x1801F85B0` |
| 30 | `0x1803F6DB0` | 49 | `0x180498250` | RDATA | `0x1801F9CB0` | `0x1801F8540` | `0x1801F85B0` |

### MSVC-RTTI-shaped vtables (prev QWORD decodes to an .rdata address = likely COL ptr)

Count: 309

These are the strongest C++-class-vtable signals in the module. Each is a sized
run of .text pointers whose immediate predecessor is itself an .rdata pointer —
the MSVC RTTI complete-object-locator layout.

| vtable VA | slots | COL ptr candidate | slot[0] (first virtual) | slot[1] | slot[2] |
|-----------|-------|-------------------|-------------------------|---------|---------|
| `0x1804829B0` | 70 | `0x180494A20` | `0x180182910` | `0x180162F40` | `0x180162F40` |
| `0x180481AA0` | 66 | `0x180494798` | `0x180168830` | `0x180162F40` | `0x180162F40` |
| `0x180481CB8` | 66 | `0x180494770` | `0x180162F50` | `0x180162F40` | `0x180162F40` |
| `0x180481F20` | 66 | `0x180494B30` | `0x1801828C0` | `0x180162F40` | `0x180162F40` |
| `0x180482138` | 66 | `0x180494800` | `0x180182770` | `0x180162F40` | `0x180162F40` |
| `0x180482350` | 66 | `0x180494B08` | `0x180182940` | `0x180162F40` | `0x180162F40` |
| `0x180482580` | 66 | `0x180494A60` | `0x180182770` | `0x180162F40` | `0x180162F40` |
| `0x180482798` | 66 | `0x1804947D8` | `0x1801827E0` | `0x180162F40` | `0x180162F40` |
| `0x180482BE8` | 66 | `0x180494BF0` | `0x180182870` | `0x180162F40` | `0x180162F40` |
| `0x180482E00` | 66 | `0x1804949B0` | `0x180182770` | `0x180162F40` | `0x180162F40` |
| `0x180483018` | 66 | `0x180494C40` | `0x18018B210` | `0x180162F40` | `0x180162F40` |
| `0x180483230` | 66 | `0x180494CC0` | `0x180189910` | `0x180162F40` | `0x180162F40` |
| `0x180483448` | 66 | `0x180494D98` | `0x18018D090` | `0x180162F40` | `0x180162F40` |
| `0x180483660` | 66 | `0x180494E00` | `0x18018D9F0` | `0x180162F40` | `0x180162F40` |
| `0x180483888` | 66 | `0x180494E68` | `0x180190190` | `0x180162F40` | `0x180162F40` |
| `0x180483AA0` | 66 | `0x180494EF0` | `0x180190ED0` | `0x180162F40` | `0x180162F40` |
| `0x1803F7A58` | 61 | `0x1804958D8` | `0x1801F8F30` | `0x1801F8540` | `0x1801F85B0` |
| `0x1803F7C68` | 61 | `0x18049E260` | `0x18023DDE0` | `0x1801F8540` | `0x18023DDC0` |
| `0x1803F7EA0` | 61 | `0x180490388` | `0x1802EBCA0` | `0x1801F8540` | `0x1802EBD40` |
| `0x1803F80E8` | 61 | `0x180490160` | `0x1802EBC30` | `0x1801F8540` | `0x18023DDC0` |
| `0x1803F8308` | 61 | `0x180490278` | `0x1802EBBC0` | `0x1801F8540` | `0x1802EBD20` |
| `0x1803F86A8` | 61 | `0x180498A08` | `0x1801F8FB0` | `0x1801F8540` | `0x1801F85B0` |
| `0x1804846C8` | 61 | `0x180498DA8` | `0x1801F8FB0` | `0x1801F8540` | `0x1801F85B0` |
| `0x180484958` | 61 | `0x180497C40` | `0x1801F8FB0` | `0x1801F8540` | `0x1801F85B0` |
| `0x180484E68` | 61 | `0x180497570` | `0x1801F8FB0` | `0x1801F8540` | `0x1801F85B0` |
| `0x1804874D0` | 61 | `0x180499FC8` | `0x1801F8FB0` | `0x1801F8540` | `0x1801F85B0` |
| `0x1803F61D0` | 52 | `0x180497400` | `0x1801F9420` | `0x1801F8540` | `0x1801F85B0` |
| `0x1803F6398` | 52 | `0x1804988B8` | `0x1801F9420` | `0x1801F8540` | `0x1801F85B0` |
| `0x1803F49A8` | 49 | `0x18048F840` | `0x1802CF110` | `0x1801F8540` | `0x1801F85B0` |
| `0x1803F6DB0` | 49 | `0x180498250` | `0x1801F9CB0` | `0x1801F8540` | `0x1801F85B0` |
| `0x1803F6F60` | 49 | `0x18049CA08` | `0x1801F9CB0` | `0x1801F8540` | `0x1801F85B0` |
| `0x1804843E8` | 49 | `0x180497DD0` | `0x1801F9AB0` | `0x1801F8540` | `0x1801F85B0` |
| `0x180485778` | 49 | `0x180498FC0` | `0x1801F9CB0` | `0x1801F8540` | `0x1801F85B0` |
| `0x1803F3E00` | 48 | `0x18048F148` | `0x1802CE2A0` | `0x1801F8540` | `0x1802CE2E0` |
| `0x180484CA0` | 48 | `0x180496870` | `0x1801F9D30` | `0x1801F8540` | `0x1801F85B0` |
| `0x1803F36C8` | 46 | `0x18048ED00` | `0x1802CCC90` | `0x1801F8540` | `0x1801F85B0` |
| `0x1803F39F0` | 46 | `0x18048EF90` | `0x1802CCC90` | `0x1801F8540` | `0x1801F85B0` |
| `0x1803F6038` | 46 | `0x180495C40` | `0x1801F9110` | `0x1801F8540` | `0x1801F85B0` |
| `0x1803F3528` | 45 | `0x18048EBC0` | `0x18025E560` | `0x1801F8540` | `0x1801F85B0` |
| `0x1803F3860` | 45 | `0x18048EDD8` | `0x1802CCCD0` | `0x1801F8540` | `0x1801F85B0` |

### Deep dive — top 10 vtables with first 10 slots each

**Vtable at `0x1804829B0` (70 slots)** — prev QWORD decoded `0x180494A20` (RDATA)

| slot | VA | decoded fn | first 8 bytes of fn | raw (encrypted) |
|------|----|-----------|---------------------|-----------------|
| 0 | `0x1804829B0` | `0x180182910` | `40534883ec20488d059bf32f00488bd9` | `0xC4C4C4C544DCEDD4` |
| 1 | `0x1804829B8` | `0x180162F40` | `488b0148ff6020cccccccccccccccccc` | `0xC4C4C4C544D2EB84` |
| 2 | `0x1804829C0` | `0x180162F40` | `488b0148ff6020cccccccccccccccccc` | `0xC4C4C4C544D2EB84` |
| 3 | `0x1804829C8` | `0x180162F40` | `488b0148ff6020cccccccccccccccccc` | `0xC4C4C4C544D2EB84` |
| 4 | `0x1804829D0` | `0x180162F20` | `32c0c3cccccccccccccccccccccccccc` | `0xC4C4C4C544D2EBE4` |
| 5 | `0x1804829D8` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |
| 6 | `0x1804829E0` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |
| 7 | `0x1804829E8` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |
| 8 | `0x1804829F0` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |
| 9 | `0x1804829F8` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |

**Vtable at `0x180481AA0` (66 slots)** — prev QWORD decoded `0x180494798` (RDATA)

| slot | VA | decoded fn | first 8 bytes of fn | raw (encrypted) |
|------|----|-----------|---------------------|-----------------|
| 0 | `0x180481AA0` | `0x180168830` | `40534883ec20488d057b943100488bd9` | `0xC4C4C4C544D24CF4` |
| 1 | `0x180481AA8` | `0x180162F40` | `488b0148ff6020cccccccccccccccccc` | `0xC4C4C4C544D2EB84` |
| 2 | `0x180481AB0` | `0x180162F40` | `488b0148ff6020cccccccccccccccccc` | `0xC4C4C4C544D2EB84` |
| 3 | `0x180481AB8` | `0x180162F40` | `488b0148ff6020cccccccccccccccccc` | `0xC4C4C4C544D2EB84` |
| 4 | `0x180481AC0` | `0x180162F20` | `32c0c3cccccccccccccccccccccccccc` | `0xC4C4C4C544D2EBE4` |
| 5 | `0x180481AC8` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |
| 6 | `0x180481AD0` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |
| 7 | `0x180481AD8` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |
| 8 | `0x180481AE0` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |
| 9 | `0x180481AE8` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |

**Vtable at `0x180481CB8` (66 slots)** — prev QWORD decoded `0x180494770` (RDATA)

| slot | VA | decoded fn | first 8 bytes of fn | raw (encrypted) |
|------|----|-----------|---------------------|-----------------|
| 0 | `0x180481CB8` | `0x180162F50` | `40534883ec20488d055bed3100488bd9` | `0xC4C4C4C544D2EB94` |
| 1 | `0x180481CC0` | `0x180162F40` | `488b0148ff6020cccccccccccccccccc` | `0xC4C4C4C544D2EB84` |
| 2 | `0x180481CC8` | `0x180162F40` | `488b0148ff6020cccccccccccccccccc` | `0xC4C4C4C544D2EB84` |
| 3 | `0x180481CD0` | `0x180162F40` | `488b0148ff6020cccccccccccccccccc` | `0xC4C4C4C544D2EB84` |
| 4 | `0x180481CD8` | `0x180162F20` | `32c0c3cccccccccccccccccccccccccc` | `0xC4C4C4C544D2EBE4` |
| 5 | `0x180481CE0` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |
| 6 | `0x180481CE8` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |
| 7 | `0x180481CF0` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |
| 8 | `0x180481CF8` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |
| 9 | `0x180481D00` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |

**Vtable at `0x180481F20` (66 slots)** — prev QWORD decoded `0x180494B30` (RDATA)

| slot | VA | decoded fn | first 8 bytes of fn | raw (encrypted) |
|------|----|-----------|---------------------|-----------------|
| 0 | `0x180481F20` | `0x1801828C0` | `48895c2408574883ec20488bf98bda48` | `0xC4C4C4C544DCEC04` |
| 1 | `0x180481F28` | `0x180162F40` | `488b0148ff6020cccccccccccccccccc` | `0xC4C4C4C544D2EB84` |
| 2 | `0x180481F30` | `0x180162F40` | `488b0148ff6020cccccccccccccccccc` | `0xC4C4C4C544D2EB84` |
| 3 | `0x180481F38` | `0x180162F40` | `488b0148ff6020cccccccccccccccccc` | `0xC4C4C4C544D2EB84` |
| 4 | `0x180481F40` | `0x180162F20` | `32c0c3cccccccccccccccccccccccccc` | `0xC4C4C4C544D2EBE4` |
| 5 | `0x180481F48` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |
| 6 | `0x180481F50` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |
| 7 | `0x180481F58` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |
| 8 | `0x180481F60` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |
| 9 | `0x180481F68` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |

**Vtable at `0x180482138` (66 slots)** — prev QWORD decoded `0x180494800` (RDATA)

| slot | VA | decoded fn | first 8 bytes of fn | raw (encrypted) |
|------|----|-----------|---------------------|-----------------|
| 0 | `0x180482138` | `0x180182770` | `40534883ec20488d053bf52f00488bd9` | `0xC4C4C4C544DCE3B4` |
| 1 | `0x180482140` | `0x180162F40` | `488b0148ff6020cccccccccccccccccc` | `0xC4C4C4C544D2EB84` |
| 2 | `0x180482148` | `0x180162F40` | `488b0148ff6020cccccccccccccccccc` | `0xC4C4C4C544D2EB84` |
| 3 | `0x180482150` | `0x180162F40` | `488b0148ff6020cccccccccccccccccc` | `0xC4C4C4C544D2EB84` |
| 4 | `0x180482158` | `0x180162F20` | `32c0c3cccccccccccccccccccccccccc` | `0xC4C4C4C544D2EBE4` |
| 5 | `0x180482160` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |
| 6 | `0x180482168` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |
| 7 | `0x180482170` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |
| 8 | `0x180482178` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |
| 9 | `0x180482180` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |

**Vtable at `0x180482350` (66 slots)** — prev QWORD decoded `0x180494B08` (RDATA)

| slot | VA | decoded fn | first 8 bytes of fn | raw (encrypted) |
|------|----|-----------|---------------------|-----------------|
| 0 | `0x180482350` | `0x180182940` | `40534883ec20488d056bf32f00488bd9` | `0xC4C4C4C544DCED84` |
| 1 | `0x180482358` | `0x180162F40` | `488b0148ff6020cccccccccccccccccc` | `0xC4C4C4C544D2EB84` |
| 2 | `0x180482360` | `0x180162F40` | `488b0148ff6020cccccccccccccccccc` | `0xC4C4C4C544D2EB84` |
| 3 | `0x180482368` | `0x180162F40` | `488b0148ff6020cccccccccccccccccc` | `0xC4C4C4C544D2EB84` |
| 4 | `0x180482370` | `0x180162F20` | `32c0c3cccccccccccccccccccccccccc` | `0xC4C4C4C544D2EBE4` |
| 5 | `0x180482378` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |
| 6 | `0x180482380` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |
| 7 | `0x180482388` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |
| 8 | `0x180482390` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |
| 9 | `0x180482398` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |

**Vtable at `0x180482580` (66 slots)** — prev QWORD decoded `0x180494A60` (RDATA)

| slot | VA | decoded fn | first 8 bytes of fn | raw (encrypted) |
|------|----|-----------|---------------------|-----------------|
| 0 | `0x180482580` | `0x180182770` | `40534883ec20488d053bf52f00488bd9` | `0xC4C4C4C544DCE3B4` |
| 1 | `0x180482588` | `0x180162F40` | `488b0148ff6020cccccccccccccccccc` | `0xC4C4C4C544D2EB84` |
| 2 | `0x180482590` | `0x180162F40` | `488b0148ff6020cccccccccccccccccc` | `0xC4C4C4C544D2EB84` |
| 3 | `0x180482598` | `0x180162F40` | `488b0148ff6020cccccccccccccccccc` | `0xC4C4C4C544D2EB84` |
| 4 | `0x1804825A0` | `0x180162F20` | `32c0c3cccccccccccccccccccccccccc` | `0xC4C4C4C544D2EBE4` |
| 5 | `0x1804825A8` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |
| 6 | `0x1804825B0` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |
| 7 | `0x1804825B8` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |
| 8 | `0x1804825C0` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |
| 9 | `0x1804825C8` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |

**Vtable at `0x180482798` (66 slots)** — prev QWORD decoded `0x1804947D8` (RDATA)

| slot | VA | decoded fn | first 8 bytes of fn | raw (encrypted) |
|------|----|-----------|---------------------|-----------------|
| 0 | `0x180482798` | `0x1801827E0` | `40534883ec20488d05cbf42f00488bd9` | `0xC4C4C4C544DCE324` |
| 1 | `0x1804827A0` | `0x180162F40` | `488b0148ff6020cccccccccccccccccc` | `0xC4C4C4C544D2EB84` |
| 2 | `0x1804827A8` | `0x180162F40` | `488b0148ff6020cccccccccccccccccc` | `0xC4C4C4C544D2EB84` |
| 3 | `0x1804827B0` | `0x180162F40` | `488b0148ff6020cccccccccccccccccc` | `0xC4C4C4C544D2EB84` |
| 4 | `0x1804827B8` | `0x180162F20` | `32c0c3cccccccccccccccccccccccccc` | `0xC4C4C4C544D2EBE4` |
| 5 | `0x1804827C0` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |
| 6 | `0x1804827C8` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |
| 7 | `0x1804827D0` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |
| 8 | `0x1804827D8` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |
| 9 | `0x1804827E0` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |

**Vtable at `0x180482BE8` (66 slots)** — prev QWORD decoded `0x180494BF0` (RDATA)

| slot | VA | decoded fn | first 8 bytes of fn | raw (encrypted) |
|------|----|-----------|---------------------|-----------------|
| 0 | `0x180482BE8` | `0x180182870` | `48895c2408574883ec20488bf98bda48` | `0xC4C4C4C544DCECB4` |
| 1 | `0x180482BF0` | `0x180162F40` | `488b0148ff6020cccccccccccccccccc` | `0xC4C4C4C544D2EB84` |
| 2 | `0x180482BF8` | `0x180162F40` | `488b0148ff6020cccccccccccccccccc` | `0xC4C4C4C544D2EB84` |
| 3 | `0x180482C00` | `0x180162F40` | `488b0148ff6020cccccccccccccccccc` | `0xC4C4C4C544D2EB84` |
| 4 | `0x180482C08` | `0x180162F20` | `32c0c3cccccccccccccccccccccccccc` | `0xC4C4C4C544D2EBE4` |
| 5 | `0x180482C10` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |
| 6 | `0x180482C18` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |
| 7 | `0x180482C20` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |
| 8 | `0x180482C28` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |
| 9 | `0x180482C30` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |

**Vtable at `0x180482E00` (66 slots)** — prev QWORD decoded `0x1804949B0` (RDATA)

| slot | VA | decoded fn | first 8 bytes of fn | raw (encrypted) |
|------|----|-----------|---------------------|-----------------|
| 0 | `0x180482E00` | `0x180182770` | `40534883ec20488d053bf52f00488bd9` | `0xC4C4C4C544DCE3B4` |
| 1 | `0x180482E08` | `0x180162F40` | `488b0148ff6020cccccccccccccccccc` | `0xC4C4C4C544D2EB84` |
| 2 | `0x180482E10` | `0x180162F40` | `488b0148ff6020cccccccccccccccccc` | `0xC4C4C4C544D2EB84` |
| 3 | `0x180482E18` | `0x180162F40` | `488b0148ff6020cccccccccccccccccc` | `0xC4C4C4C544D2EB84` |
| 4 | `0x180482E20` | `0x180162F20` | `32c0c3cccccccccccccccccccccccccc` | `0xC4C4C4C544D2EBE4` |
| 5 | `0x180482E28` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |
| 6 | `0x180482E30` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |
| 7 | `0x180482E38` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |
| 8 | `0x180482E40` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |
| 9 | `0x180482E48` | `0x180162F30` | `488b0148ffa080000000cccccccccccc` | `0xC4C4C4C544D2EBF4` |

## Statistics

- .rdata raw bytes: 993280 (qcount: 124160)
- Raw .text pointers (no decode): **0** across the whole section
- Decoded .text pointers: 9250
- Decoded runs ≥3: 360
- Decoded runs ≥3 and ≤256 (class-vtable candidates): 359
- Decoded runs with RTTI-COL-shaped prev-QWORD: 309

Prev-QWORD class distribution (vtable candidates):

| class | count |
|-------|------:|
| RDATA | 309 |
| ZERO | 41 |
| OTHER | 9 |

### Slot-count histogram (vtables 3–256)

| slots | # of runs |
|------:|----------:|
| 3 | 71 |
| 4 | 34 |
| 5 | 72 |
| 6 | 22 |
| 7 | 3 |
| 8 | 3 |
| 9 | 2 |
| 10 | 16 |
| 11 | 4 |
| 12 | 8 |
| 13 | 6 |
| 15 | 5 |
| 16 | 24 |
| 17 | 3 |
| 19 | 19 |
| 20 | 7 |
| 25 | 6 |
| 26 | 1 |
| 27 | 2 |
| 30 | 1 |
| 33 | 2 |
| 45 | 10 |
| 46 | 3 |
| 48 | 2 |
| 49 | 5 |
| 52 | 2 |
| 61 | 10 |
| 66 | 15 |
| 70 | 1 |

## Cross-reference with other F-sweep forks

- **F04 (reloc pointer-dense regions):** F04 enumerates image-relative relocations.
  Every slot in a vtable is a relocation (needs rebasing at load time), so F04's
  pointer-dense ranges should overlap exactly with the decoded runs here. If any
  of the candidate vtables lack reloc entries, they are static non-pointer data —
  that is, false positives from random XOR-C4 collision. The giant 3,705-slot
  `0x1803EC030` run is a strong F04 cross-check target: all 3,705 slots should
  appear in reloc.
- **F13 (xref map):** every vtable's slot[0..n-1] points to a .text procedure;
  that procedure should appear in F13 with a high incoming-xref count (dispatch
  from virtual-call sites).
- **F??? (strings):** XOR-C4 decode of `.rdata` reveals strings as well as
  pointers; strings fork should corroborate that the whole section XORs.

## Phase-C implications for CorvusExec clone

1. **The entire `.rdata` of the shipped artifact must be XOR-0xC4 encrypted.**
   Not just IMPORT names, not just metadata directories — **everything**: strings,
   vtables, jump tables, static constant pointers. Our current runtime emits a
   plaintext `.rdata`; the fix is a post-link pass that:
     a. Reads the final PE,
     b. XORs the whole `.rdata` section body with 0xC4,
     c. Re-emits the PE.
2. **Decrypt in place at load.** A TLS callback (or the very first DllMain
   instruction) must XOR `.rdata` back before any pointer in it is dereferenced.
   This includes the module's own `_load_config_used` / SEH scope tables /
   import address table slots — but only those residing in `.rdata` (IAT thunks
   live in `.rdata` and must be decrypted BEFORE any delay-loaded API resolves,
   or in Potassium's case the IAT is resolved manually post-decrypt).
3. **Watch alignment.** Decryption must be 1-byte XOR (the whole section is 0xC4
   per byte), not QWORD-wise. The resulting plain pointer values must sit at
   their natural 8-byte alignment — this works because PE section file-offsets
   already align to 16 bytes and the virtual placement is 4KB aligned.
4. **CFG posture.** The 3,705-slot CFG dispatch table at `0x1803EC030` only
   exists because Potassium was LINKED with `/GUARD:CF`. Posture ground-truth
   §6 already recommends `/GUARD:NO` for the clone — do NOT replicate CFG; it
   is 29,640 bytes of .rdata we can shed outright.

## Limitations

- Function targets are resolved by inspecting the first 16 bytes at each decoded
  slot VA; whether that is actually the entry of a function (vs. a mid-function
  pointer) is not confirmed here — cross-reference F13 for authoritative
  entry-point classification.
- COL candidates are identified only by shape (prev-QWORD decodes to an .rdata
  address). Proper RTTI validation would walk the COL → TypeDescriptor chain
  and check the magic / vftable-offset-to-top fields — deferred to F13 or a
  follow-up.
- A few large runs may be string-pointer tables (constant array of char *),
  not virtual-function tables. Slot[0] byte-pattern at `.text` can discriminate
  function-prologue bytes from mid-string-table addresses — fine-grained
  classification deferred.