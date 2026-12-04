# Potassium.dll posture — ground truth 2026-11-29

Binary: `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll`
Size: 10,548,736 bytes (0xA0F000)
SHA256 (REA): `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233`
Opened this session via `mcp__rea__open_binary`; pefile 2024.8.26 cross-check via `potassium_posture2.py`.

**Why this doc:** Phase B RE for the Potassium-copy pivot (`Plans/2026-11-29-potassium-copy-pivot.md`). The plan §1/§2 shipped with two inherited errors that this session's byte reads refute:
1. Plan §1 said cb.userthread / cb.interrupt install VAs `0x18034C4DF` / `0x18034C4E6` — **actual VAs are 0x18034C2DF / 0x18034C2E6** (off by 0x200; raw offsets stay correct).
2. Plan §2 said "Export count = 1" — **actual export count is 0** (no EXPORT data directory).

Byte-citations below.

---

## 1. PE Data Directories (all 16, byte-cited)

Dumped via pefile this session (`potassium_posture2.py` output 2026-11-29):

| # | Dir | RVA | Size | Populated? |
|---|---|---|---|---|
| 0 | EXPORT | 0 | 0 | **NO** — 0 exports |
| 1 | IMPORT | `0x004d982c` | `0x0000021c` | yes (standard import table) |
| 2 | RESOURCE | `0x0051b000` | `0x000000f8` | yes (tiny — 248 bytes, likely version/manifest) |
| 3 | EXCEPTION | `0x004fa000` | `0x00020a84` | yes (`.pdata`) |
| 4 | SECURITY | 0 | 0 | **NO** — unsigned |
| 5 | BASERELOC | `0x0051c000` | `0x00006338` | yes |
| 6 | DEBUG | `0x0048eac0` | `0x00000038` | yes BUT **XOR-0xC4'd** (see §3) |
| 7 | ARCH | 0 | 0 | — |
| 8 | GLOBALPTR | 0 | 0 | — |
| 9 | TLS | `0x0048eb00` | `0x00000028` | yes BUT **XOR-0xC4'd** |
| 10 | LOAD_CONFIG | `0x0048e980` | `0x00000140` | yes BUT **XOR-0xC4'd** |
| 11 | BOUND_IMPORT | 0 | 0 | — |
| 12 | IAT | `0x003eb000` | `0x00000ff0` | yes (4080 bytes of IAT) |
| 13 | DELAY_IMPORT | 0 | 0 | — |
| 14 | COM | 0 | 0 | — |
| 15 | RESERVED | 0 | 0 | — |

## 2. Section table (6 sections — NO `.tls` section)

| Name | VAddr | VSize | RawOff | RawSize | Characteristics |
|---|---|---|---|---|---|
| `.text` | `0x00001000` | `0x003e9c41` | `0x00000400` | `0x003e9e00` | `0x60000020` (CODE|EXEC|READ) |
| `.rdata` | `0x003eb000` | `0x000f2748` | `0x003ea200` | `0x000f2800` | `0x40000040` (IDATA|READ) |
| `.data` | `0x004de000` | `0x0001b0e8` | `0x004dca00` | `0x0000ba00` | `0xc0000040` (IDATA|READ|WRITE) |
| `.pdata` | `0x004fa000` | `0x00020a84` | `0x004e8400` | `0x00020c00` | `0x40000040` |
| `.rsrc` | `0x0051b000` | `0x000000f8` | `0x00509000` | `0x00000200` | `0x40000040` |
| `.reloc` | `0x0051c000` | `0x00006338` | `0x00509200` | `0x00006400` | `0x42000040` (IDATA|READ|DISCARDABLE) |

`.text` raw is 3,988,480 bytes (0x3E9E00). `.rdata` raw = 993,280 (0xF2800). SizeOfImage = 0x523000 (~5.1 MB virtual).

## 3. XOR-0xC4 metadata obfuscation (discovered this session)

Every "optional" PE directory that the Windows loader does NOT require for load — TLS, LoadConfig, Debug, and parts of IMPORT — has its structure fields **XOR'd byte-wise with 0xC4 on disk**. Reserved bytes that would be 0 are stored as `0xC4`; bytes with real content (e.g. RVA low-byte 0x60) stay as `(real_byte XOR 0xC4)`. Pefile parses the raw bytes, yielding garbage numbers but **the raw bytes are recoverable** by XOR C4 per byte.

Byte evidence (pefile output verbatim, all XOR C4 per byte to reveal):

### LoadConfig (dir RVA 0x48E980, Size 0x140):

| Field (raw pefile read) | XOR-0xC4 decoded |
|---|---|
| `Size = 0xc4c4c584` | `0x00000140` ✓ matches dir Size |
| `GuardFlags = 0xc4c4c5c4` | `0x00000100` |
| `GuardCFCheckFunctionPointer = 0xc4c4c4c544fa7b34` | `0x00000001803EBFF0` — ptr into `.rdata` |
| `GuardCFDispatchFunctionPointer = 0xc4c4c4c544fa04c4` | `0x00000001803EC000` |
| `GuardCFFunctionTable = 0xc4c4c4c4c4c4c4c4` | `0x0000000000000000` (null) |
| `GuardCFFunctionCount = 0xc4c4c4c4c4c4c4c4` | `0x0000000000000000` |
| `SecurityCookie = 0xc4c4c4c544892804` | `0x000000018 04DECC0` — ptr into `.data` |

### TLS (dir RVA 0x48EB00, Size 0x28):

| Field | XOR-0xC4 |
|---|---|
| `StartAddressOfRawData = 0xc4c4c4c5448d3bbc` | `0x00000001 8049FF78` |
| `EndAddressOfRawData = 0xc4c4c4c5448d3b6c` | `0x00000001 8049FFA8` |
| `AddressOfIndex = 0xc4c4c4c5448a1e90` | `0x00000001 804EDA54` |
| `AddressOfCallBacks = 0xc4c4c4c544fbf0dc` | `0x00000001 803B3418` |

TLS directory RVA is `0x48EB00` — inside `.rdata`. The STRUCTURE fields are XOR'd. The TLS CALLBACK ARRAY `AddressOfCallBacks` after decode = `0x1803B3418` which maps to `.text` section. So Potassium **does reference a TLS callback** but obscures the pointer.

**Why this works**: Windows loader only parses TLS if `DllCharacteristics` or process type triggers it; for a DLL without explicit TLS invocation at load, the obfuscated directory doesn't fail the load but static analyzers (pefile, Ghidra load-config parser, YARA rules keyed on TLS structure sanity) fail or skip.

### Debug (dir RVA 0x48EAC0, Size 0x38):
Same treatment — pefile shows `type=3301229769` = `0xC4C4C4C9` XOR `0xC4C4C4C4` = `0x0000000D`.

## 4. DllCharacteristics + build posture

- `DllCharacteristics = 0x0160`
  - `IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040` ✓
  - `IMAGE_DLLCHARACTERISTICS_NX_COMPAT = 0x0100` ✓
  - `IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA = 0x0020` ✓
  - `IMAGE_DLLCHARACTERISTICS_GUARD_CF = 0x4000` **absent** — CFG disabled (matches plan §2)
- `CheckSum = 0x00000000` — not computed (loader ignores for DLLs unless kernel/system DLL)
- `AddressOfEntryPoint = 0x3D7190` (RVA) → **VA 0x1803D7190** ✓ matches plan §1 DllMain shell
- `ImageBase = 0x180000000`
- `ImpHash = ""` (pefile declines to compute — import name table has XOR-obfuscated name hints)

## 5. IMPORT directory bytes (XOR-C4 obfuscated)

Read 540 bytes from VA `0x1804D982C` (dir RVA 0x4D982C in `.data` region, not `.rdata` — unusual placement for imports). Raw first 40 bytes:

```
c4 60 89 c4  c4 c4 c4 c4  c4 c4 c4 c4  c4 c4 c4 c4   16B IMAGE_IMPORT_DESCRIPTOR
0e 6e 89 c4  7c 7d fa c4                             last 4 of descriptor #1 (FirstThunk) + ...
```

Decoded (XOR C4 per byte) — descriptor #1:
```
OriginalFirstThunk = 0x004DA400 (RVA to the OFT array)
TimeDateStamp      = 0
ForwarderChain     = 0
Name               = 0           ← suspicious
FirstThunk         = 0x004DAACA  (RVA to the FT array)
```

Name=0 means the standard import table STRUCTURE is present but DLL name RVAs are nulled. The loader uses `OriginalFirstThunk` to find the hint/name table; if Name is zero the loader would fault, so Potassium's resolution must be done DIFFERENTLY — either:
- a) Loader never uses this table (image is loaded manually after header rewrite)
- b) The runtime patches Name RVAs into the descriptors in-place before the loader walks IMPORT
- c) pefile mis-read because the descriptor format itself is further obfuscated

Delta descriptors in the dump show `0e 6e 89 c4` pattern at offsets `+16` — that would be FirstThunk RVA for first descriptor = `0x004DAACA`. Subsequent descriptors visible in raw ending at offset 0x21C (end of IMPORT dir). Counting: 0x21C / 0x14 = 27 slots (26 real + 1 null-terminator).

**Takeaway for Phase C**: Potassium is manually-mapped or loaded by its own injector (external loader), which patches the IAT at runtime; the IMPORT directory exists mostly as camouflage. Our Phase C design must likewise not rely on a conventional IMPORT dir for the 7-API DllMain set.

## 6. DllMain entry bytes @ VA 0x1803D7190 (first 128 bytes)

Raw hex (bytes as read this session):
```
48 89 5C 24 08    mov  [rsp+8], rbx
48 89 74 24 10    mov  [rsp+0x10], rsi
57                push rdi
48 83 EC 20       sub  rsp, 0x20
49 8B F8          mov  rdi, r8        ; r8 = lpReserved
8B DA             mov  ebx, edx       ; edx = fdwReason
48 8B F1          mov  rsi, rcx       ; rcx = hinstDLL
83 FA 01          cmp  edx, 1         ; DLL_PROCESS_ATTACH
75 05             jne  +0x5
E8 2F 03 00 00    call +0x32F         ; init on PROCESS_ATTACH -> VA 0x1803D74C4
4C 8B C7          mov  r8, rdi
8B D3             mov  edx, ebx
48 8B CE          mov  rcx, rsi
48 8B 5C 24 30    mov  rbx, [rsp+0x30]
48 8B 74 24 38    mov  rsi, [rsp+0x38]
48 83 C4 20       add  rsp, 0x20
5F                pop  rdi
E9 83 FE FF FF    jmp  -0x17D         ; tail jmp -> VA 0x1803D7040 (CRT DllMainCRTStartup)
CC CC CC          int3 int3 int3      ; pad to 16-byte align
```

This is the canonical MSVC `__scrt_dllmain_crt_thunk` wrapper. The prologue bytes matching plan §1 verbatim:
```
48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 20 49 8B F8 8B DA 48 8B F1 83 FA 01 75 05 E8 2F 03 00 00
```

Next bytes starting at VA 0x1803D71C0 (after int3 pad):
```
48 83 EC 28       sub  rsp, 0x28
4D 8B 41 38       mov  r8, [r9+0x38]
48 8B CA          mov  rcx, rdx
49 8B D1          mov  rdx, r9
E8 0D 00 00 00    call +0xD           -> 0x1803D71D5 (another init helper)
B8 01 00 00 00    mov  eax, 1
48 83 C4 28       add  rsp, 0x28
C3                ret
```

## 7. cb-install sites — VA correction

### 7a. cb.preresume install (plan §1 VA = correct)

VA `0x1803423D0`, raw `0x3417D0`, read 32 bytes this session:
```
48 89 87 F8 06 00 00    mov  [rdi+0x6F8], rax     ; cb.preresume = rax
48 8D AF 10 07 00 00    lea  rbp, [rdi+0x710]
48 8D 05 9B 07 00 00    lea  rax, [rip+0x79B]     ; next callback ptr
48 8B D6                mov  rdx, rsi
4C 8D 05 61 53 0C 00    lea  r8, [rip+0xC5361]    ; far data (table?)
48 ...
```

### 7b. cb.userthread + cb.interrupt install — plan §1 VAs OFF BY 0x200

**Correct VAs** (confirmed this session):
- `cb.userthread = X` @ VA `0x18034C2DF` (NOT `0x18034C4DF`), raw `0x34B6DF`
- `cb.interrupt = NULL` @ VA `0x18034C2E6` (NOT `0x18034C4E6`), raw `0x34B6E6`

Bytes read at VA 0x18034C2DF (32 bytes):
```
48 89 87 B8 06 00 00                mov  [rdi+0x6B8], rax     ; cb.userthread = rax
48 C7 87 A8 06 00 00 00 00 00 00    mov  qword [rdi+0x6A8], 0 ; cb.interrupt = 0
33 C0                               xor  eax, eax
8B D8                               mov  ebx, eax
E9 BE FA FF FF                      jmp  -0x142
48 8B 46 18                         mov  rax, [rsi+0x18]
0F ...
```

### Install byte sequences to emit in Phase C:

| Primitive | Exact bytes (Potassium match) |
|---|---|
| `cb.preresume = X` | `48 89 87 F8 06 00 00` |
| `cb.userthread = X` | `48 89 87 B8 06 00 00` |
| `cb.interrupt = NULL` | `48 C7 87 A8 06 00 00 00 00 00 00` |

Where `rdi` = `P` (the install function's first param). The `P → gS` producer stays Enigma-opaque at rest; dynamic to resolve.

## 8. Implications for Phase C

**Posture table revised** (what runtime.dll must match):

| Property | Potassium ground-truth | Phase C target |
|---|---|---|
| `0F 05` syscall stubs | 0 | 0 |
| Exports | **0** (not 1 as plan §2 said) | 0 |
| TLS directory | Present + XOR-C4'd | Either absent (simpler) or XOR-C4'd (parity) |
| CFG | Disabled (GUARD_CF=0) | Disabled via `/GUARD:NO` |
| SecurityCookie | Present but XOR-C4'd pointer | `/GS-` + zero the cookie dir |
| LoadConfig | Present + XOR-C4'd | Either absent or XOR-C4'd |
| Debug dir | Present + XOR-C4'd | Either absent or XOR-C4'd |
| Checksum | 0 | 0 (don't compute) |
| Standard IMPORT dir | Present with Name=0 nulled | Must decide: minimal plaintext, or Name=0 nulled like Potassium with external IAT patch |
| DllCharacteristics | 0x0160 (NX+HIGH_ENTROPY+DYNAMIC_BASE, NO GUARD_CF) | Same |
| Entry @ RVA | MSVC `__scrt_dllmain_crt_thunk` | Same byte-shape (MSVC build with `/ENTRY:DllMain` or let linker emit canonical) |
| Sections | 6: `.text .rdata .data .pdata .rsrc .reloc` | Same |
| cb install | `mov [rdi+0x6F8/6B8/6A8]` bytes exact | Same (VA offsets adjusted for our image base) |

**Critical design decision for Phase C**: the XOR-C4 metadata obfuscation is a post-build pass, not a compiler flag. We can:
- Build normally with `/GUARD:NO /GS-`, then run a post-link tool that XOR-C4's the LoadConfig/TLS/Debug directories in-place and zeros IMPORT descriptor Name fields.
- OR deliberately keep those directories absent via linker flags (`/SAFESEH:NO`, `/NXCOMPAT:NO` — no wait, keep NX). Simpler but less YARA-match.

For first Phase C iter: ship WITHOUT the XOR-C4 pass (zero out optional dirs), verify base posture match on everything else, then add XOR-C4 pass as iter.

## 9. What's still unknown (defer or skip)

- `P → gS` producer chain (Enigma-packed at rest; dynamic to resolve — defer)
- Startup sequence from DllMain to first cb.preresume install — the init function at `VA 0x1803D74C4` + the Enigma unpack stub (dynamic)
- 7 XOR-C4 IAT API set — partial killed-fork result said "import descriptor array is XOR-0xC4 encrypted per byte on disk, and decrypting it yields plausible RVAs"; today's read confirms the per-byte XOR. Next session: walk the 27 descriptors, decode OriginalFirstThunk entries → name hints → API names, byte-cite each.
- TLS callback body at decoded VA `0x1803B3418` — what does the TLS callback DO? (probably does the P init since DllMain is a bare CRT thunk)

The TLS callback existing but obscured is a BIG clue: it likely runs the real init logic BEFORE DllMain, because Windows runs TLS callbacks for DLLs during attach prior to DllMain. So the "DllMain shell" is cover; the real work lives behind the TLS directory's XOR-C4 pointer.

## 10. References

- `Plans/2026-11-29-potassium-copy-pivot.md` §1-§2 — superseded for VAs + export count
- `RE/potassium/2026-11-24-potassium-at-rest-byte-exhaustion.md` — prior at-rest work
- `RE/potassium/deobf-potassium-tls-callback-2026-11-14.md` — prior TLS callback analysis
- scratchpad artifact: `potassium_posture2.py` + output
- Evidence IDs (REA): `ev_b190f9263eedcd44...` (userthread/interrupt bytes), `ev_f91d7fba113be3d3...` (preresume bytes), `ev_cc59451430497a42...` (import dir bytes), `ev_363ff73a0ad0b522...` (DllMain bytes)
