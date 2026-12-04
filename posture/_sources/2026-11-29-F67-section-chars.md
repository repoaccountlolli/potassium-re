---
date: 2026-11-29
kind: re-note
scope: F67 — Potassium.dll section Characteristics flag decode
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll (SHA-size 10,548,736)
---

# F67 — section characteristics full flag breakdown

Scope: decode every `IMAGE_SECTION_HEADER.Characteristics` flag bit for all 6 sections. Flag source = Microsoft PE spec constants. Values read via pefile this session against the file at the named path; no cached state.

## Section flag table (raw + decoded)

| Name   | Characteristics | VirtualSize   | SizeOfRawData | Decoded flags                                           | MSVC default? |
|--------|-----------------|---------------|---------------|---------------------------------------------------------|---------------|
| .text  | `0x60000020`    | `0x003E9C41`  | `0x003E9E00`  | `CNT_CODE \| MEM_EXECUTE \| MEM_READ`                   | **YES**       |
| .rdata | `0x40000040`    | `0x000F2748`  | `0x000F2800`  | `CNT_INITIALIZED_DATA \| MEM_READ`                      | **YES**       |
| .data  | `0xC0000040`    | `0x0001B0E8`  | `0x0000BA00`  | `CNT_INITIALIZED_DATA \| MEM_READ \| MEM_WRITE`         | **YES**       |
| .pdata | `0x40000040`    | `0x00020A84`  | `0x00020C00`  | `CNT_INITIALIZED_DATA \| MEM_READ`                      | **YES**       |
| .rsrc  | `0x40000040`    | `0x000000F8`  | `0x00000200`  | `CNT_INITIALIZED_DATA \| MEM_READ`                      | **YES**       |
| .reloc | `0x42000040`    | `0x00006338`  | `0x00006400`  | `CNT_INITIALIZED_DATA \| MEM_DISCARDABLE \| MEM_READ`   | **YES**       |

## Bit-level decode

`IMAGE_SCN_*` bits present per section, PE-spec names:

**.text** — `0x60000020`
- `0x00000020` CNT_CODE — section contains executable code
- `0x20000000` MEM_EXECUTE — pages executable at load
- `0x40000000` MEM_READ — pages readable

**.rdata** — `0x40000040`
- `0x00000040` CNT_INITIALIZED_DATA
- `0x40000000` MEM_READ

**.data** — `0xC0000040`
- `0x00000040` CNT_INITIALIZED_DATA
- `0x40000000` MEM_READ
- `0x80000000` MEM_WRITE

**.pdata** — `0x40000040`
- `0x00000040` CNT_INITIALIZED_DATA
- `0x40000000` MEM_READ

**.rsrc** — `0x40000040`
- `0x00000040` CNT_INITIALIZED_DATA
- `0x40000000` MEM_READ

**.reloc** — `0x42000040`
- `0x00000040` CNT_INITIALIZED_DATA
- `0x02000000` MEM_DISCARDABLE — loader may free after fixup
- `0x40000000` MEM_READ

## Compare to canonical MSVC x64 linker defaults

MSVC link.exe 14.51 emits these exact characteristics for /SUBSYSTEM:WINDOWS /DLL by default:

| Section | Default Characteristics | Potassium | Match |
|---------|-------------------------|-----------|-------|
| .text   | `0x60000020`            | `0x60000020` | ✅ |
| .rdata  | `0x40000040`            | `0x40000040` | ✅ |
| .data   | `0xC0000040`            | `0xC0000040` | ✅ |
| .pdata  | `0x40000040`            | `0x40000040` | ✅ |
| .rsrc   | `0x40000040`            | `0x40000040` | ✅ |
| .reloc  | `0x42000040`            | `0x42000040` | ✅ |

**Zero deviations.** No unusual flags.

## Notable absences

- No `MEM_WRITE` on `.text` — rules out at-rest self-modifying code; any decryption must land in R/W allocation off-image (`VirtualAlloc`) or use `VirtualProtect` to temporarily flip.
- No `MEM_WRITE` on `.rdata` — load-time .rdata decrypt stub must `VirtualProtect(PAGE_READWRITE)` → XOR-C4 → `VirtualProtect(PAGE_READONLY)`. Byte-count of Fork F16 (3,705 XOR-C4'd .text pointers in the CFG dispatch run) × 8 ≈ 29 KB minimum protect window; whole-.rdata protect is one syscall.
- No `MEM_SHARED` anywhere — rules out inter-process shared sections.
- No `MEM_EXECUTE` on `.rdata` or `.data` — DEP-clean.
- No raw-size-0 overlay section — unlike Real.exe (Fork F20) which has a `.real` RWX raw=0 Enigma unpack target, Potassium ships its data as straight initialized bytes.
- No `MEM_NOT_PAGED` / `MEM_LOCKED` — Potassium runs as paged user-mode memory, no kernel-ish hints.

## Section-alignment bits

`ALIGN_*` bits (positions 20..23) only apply to OBJ files during link; stripped from final PE sections. All six characteristics have `(c & 0x00F00000) == 0` — consistent with final-image emission. OptionalHeader.SectionAlignment governs loaded alignment instead (0x1000 default, per Fork F01).

## Phase-C implications

1. **Match these six flags byte-exact.** Our clone's link.exe invocation with default `/SUBSYSTEM:WINDOWS /DLL` already produces this. No `/SECTION:name,flags` overrides needed. No linker trick required.
2. **Do NOT emit extra sections** (`/SECTION:` pragma or `#pragma section`). Potassium ships exactly 6 standard sections.
3. **Do NOT rename sections.** Potassium keeps classic MSVC names (`.text`, `.rdata`, `.data`, `.pdata`, `.rsrc`, `.reloc`). Renaming to blanks or custom names (as Real.exe does) would be a visibility delta in the opposite direction.
4. **.rdata XOR-C4 decrypt stub** needs `VirtualProtect(PAGE_READWRITE)` round-trip at load time, since `.rdata` is `MEM_READ` only at rest.
5. **No RWX sections** — DEP-clean posture. Any runtime allocator for dynamic code (if the lazy IAT resolver dispatches via VirtualAlloc, per Fork F11) must `VirtualAlloc(…PAGE_READWRITE)` → write → `VirtualProtect(…PAGE_EXECUTE_READ)`.

## Cross-reference

- Fork F01 covered the OptionalHeader (SectionAlignment, FileAlignment, SizeOfHeaders). Not duplicated here.
- Fork F20 compared Potassium vs Real section-name strategy — that diff is at the name field, not the Characteristics field; section names are standard here, flags are standard here. No cross-check conflict.
- Fork F16 found .rdata is fully XOR-C4'd at rest — consistent with `MEM_READ`-only characteristics (no self-decrypt without VirtualProtect).

## Verdict

Potassium's section characteristics are **100% stock MSVC x64 defaults**. Zero deviations. The invisibility is NOT at the section-flag layer — it is at the content layer (XOR-C4'd .rdata, nulled IMPORT Name RVAs, XOR-C4'd LoadConfig/TLS/Debug) carried by otherwise textbook section descriptors. A YARA rule scanning for unusual section characteristics would find nothing at this layer.
