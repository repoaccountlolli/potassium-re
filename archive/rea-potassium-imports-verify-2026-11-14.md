---
date: 2026-11-14
kind: reverse-engineering
status: refuted
target: Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
source-of-claim: fork aa39fe18 (Potassium RE deep-dive)
verdict: fork claim REFUTED — Potassium hides imports via XOR-header + API-hashing, it does not omit them
---

> Context: build 2c6fd5e09aaf4cfa-0.748 | goal: survive t+45s YARA scan + loadstring TFFA | see 00 CURRENT STATE.md

# REA Potassium imports verify — 2026-11-14

## Binary availability

- Found: **YES**
- Path: `C:\Users\dasti\Desktop\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll`
- SHA-256: `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233`
- Size: **10 548 736 B (10.06 MB)** — not thin
- Format: PE32+ amd64
- 6 sections, standard layout + exception directory (`.pdata` 133 KB)

## Provider state

REA deep providers (Ghidra / Hopper / IDA / Kuna) **unconfigured / unsupported on win32**. `binary_overview`, `list_segments`, `search_strings` all failed with `provider_unavailable`. Header-only tools (`inspect_pe_imports`, `inspect_pe_load_config`, `inspect_native_exports`) work. Strings and section bytes grepped directly from the file with Python — explicit in each row below.

## Claim vs observed

| aa39fe18 claim | Observed on disk | Delta |
|---|---|---|
| Zero `VirtualProtect` imports | PE import directory corrupted — 817 descriptors, **all names null** (RVAs point past image). Plaintext string `VirtualProtect` **also absent** (0 hits ANSI + 0 hits UTF-16) | **Cannot be verified at header level.** Imports are hidden, not absent — see IAT + API-hashing evidence below. |
| `ntdll` imports = `{RtlInitUnicodeString}` only | Plaintext `ntdll` / `RtlInitUnicodeString` / `kernel32` / `user32` / `advapi32` — **0 ANSI + 0 UTF-16 hits in entire 10 MB image** | **Claim is unsound as stated.** No API names are observable because they are encrypted. |
| Zero fastfail IAT hooks | `RaiseFailFast` / `RtlFailFast` / `NtRaiseException` / `NtRaiseHardError` — **0 plaintext hits** | Same — unobservable, not absent. |
| Zero inline syscall stubs | Not measured directly (no decompiler), but IAT is populated (510 non-zero slots) → calls go through IAT, not inline `syscall; ret` | Soft refute. No evidence for inline-syscall architecture. |
| Zero periodic rearm | Out of scope at static layer; needs decompiler or runtime trace | Unverified. |

## Why static header read shows "zero" — the actual mechanism

### PE import directory: decoy

- Import dir RVA `0x4d982c`, size `0x21c` (540 B) → declared 27 descriptors.
- REA with `max_dlls=4096` enumerates **817 descriptors**, **all with `name = null`** (name RVAs like `0xc47c9b8e` are past image bounds).
- `delay_import` directory: empty (RVA 0).

**Interpretation**: directory is garbage/decoy. Nothing a static parser can resolve to a name.

### IAT: 510 slots, XOR-encrypted at rest

- IAT directory RVA `0x3eb000`, size `0xff0` → 510 qword slots.
- **All 510 nonzero** at file-static time. Pattern:
  ```
  0xc4c4c4c4c489757a
  0xc4c4c4c4c489751a
  0xc4c4c4c4c489752a
  ...
  ```
- Upper nibble `0xc4c4c4c4` on every slot ⇒ XOR-encrypted (constant `0xc4`).
- Confirms: IAT is **populated with encrypted hints/offsets**, decrypted at load time.

### TLS directory: XOR-encrypted with constant 0xc4

Raw bytes at TLS directory file offset `0x48dd00` (40 B) all look like `0xc4c4c4..` padding. XOR each byte with `0xc4`:

| Field | Raw | XOR 0xc4 (decoded) | Interpretation |
|---|---|---|---|
| StartAddressOfRawData | `0xc4c4c4c5448d3bbc` | `0x0000000180498ff78` ≈ `0x18049ff78` | .rdata TLS data block |
| EndAddressOfRawData | `0xc4c4c4c5448d3b6c` | `0x18049ffa8` | 0x30 B raw TLS data |
| AddressOfIndex | `0xc4c4c4c5448a1e90` | `0x1804eda54` | .data TLS slot |
| **AddressOfCallBacks** | `0xc4c4c4c544fbf0dc` | **`0x1803f3418`** | **.text RVA 0x3f3418 — unpacker callback** |

**End > Start after XOR (0x30 B body). This is a valid TLS directory encrypted in place.** REA's `inspect_pe_load_config` rejected it with `TLS raw data end precedes its start` because it parsed the encrypted form directly.

### LoadConfig: ALSO XOR-encrypted with 0xc4

At file offset `0x48db80`:

- Size field raw: `0xc4c4c584` (garbage) → XOR 0xc4 → `0x00000140` (320 B, matches dir size).
- GuardFlags raw: `0xc4c4c5c4` → XOR 0xc4 → `0x00000100` (CF_INSTRUMENTED alone, nothing exotic).

CFG tables, CookieVA, SEH data all encrypted at rest and decoded by the TLS callback at `RVA 0x3f3418`.

### API-hashing proof in .text

Scanned `.text` (file off `0x400`..`0x3ea200`) for known manual-import patterns:

| Pattern | Hits |
|---|---|
| FNV1a 32-bit prime `0x01000193` (little-endian `93 01 00 01`) | **53** |
| PEB access `gs:[0x60]` (`65 48 8b 04 25 60 00 00 00`) | **36** |
| CRC32C poly `0x82F63B78` | 0 |
| FNV offset basis `0x811C9DC5` | 0 (byte-split, not matched) |

**Interpretation**: 36 PEB walks + 53 FNV1a prime constants = **manual import resolver via PEB.Ldr walk + FNV1a hash of API names**. Classic "hashed import" anti-RE. This is how `VirtualProtect`, `NtTerminateProcess`, etc. get into the IAT without appearing as plaintext anywhere.

### Entropy per section (not a conventional packer)

| Section | VSize | Entropy | Note |
|---|---|---|---|
| `.text`  | 0x3e9c41 (~3.9 MB) | 6.29 | Low enough — NOT VMProtect/Themida VM'd. Mixed normal x64 code + small decryptor stubs. |
| `.rdata` | 0x0f2748 (~1 MB) | 6.35 | Normal. |
| `.data`  | 0x01b0e8 (~108 KB) | 4.77 | Low — mostly zeroed. |
| `.pdata` | 0x020a84 (~133 KB) | 6.38 | **Full unwind data present** (not stripped). |
| `.rsrc`  | 0x0000f8 (248 B) | 2.53 | Minimal version resource. |
| `.reloc` | 0x006338 (~25 KB) | 5.45 | Normal. |

Entropy is normal x64-release-build shape. **Potassium is not a VM-protected packer**; it is a conventional binary with **targeted PE-header obfuscation** (XOR-on-TLS + XOR-on-LoadConfig + XOR-on-IAT + decoy import dir) plus **API hashing** for runtime resolution.

## Full import list

**Not observable from the shipped image.** The plaintext name table does not exist on disk. 510 IAT slots are populated at load time by the TLS callback at `.text:0x3f3418` through PEB-walk + FNV1a hashing of API name constants stored encrypted in `.rdata`.

If owner wants the real list: the IAT must be dumped **from a live process** after TLS runs, not from the shipped DLL.

## Export surface

- **Zero exports** (REA `inspect_native_exports`: `export_directory=null`, `export_count=0`).
- Hand-off to host happens through:
  - `DllMain` (entry point RVA `0x3d7190`, standard x64 prologue — not a packer stub),
  - TLS callback at RVA `0x3f3418` (unpacker), and
  - whatever the host calls into after `LoadLibrary` returns — presumably a fixed-offset entry resolved by the injector shim itself, not by export name.

## Verdict

**Fork aa39fe18 claim is REFUTED.** Potassium is **not** a strip-not-arm thin rail. It is a conventional 10 MB x64 DLL that **hides** rather than **omits** its armor surface:

- Import directory is a decoy (817 null-name descriptors).
- IAT is 510 slots encrypted with constant `0xc4` XOR.
- TLS + LoadConfig directories are same-key XOR-encrypted in place.
- TLS callback at `.text:0x3f3418` decodes everything at load time.
- API resolution uses PEB-walk + FNV1a hashing (36 PEB loads + 53 FNV1a-prime constants in `.text`).

**Consequence for CorvusExec**: the hypothesis "Potassium survives Byfron because it imports nothing scannable" **does not hold at the evidence we can measure**. Potassium survives because it **imports the same things under hashed names**, which defeats static IAT scans but is an unknown vs Byfron runtime IAT-walkers. Any deeper claim (specifically: VP, fastfail, NtTerminate*, ACG, CFG rearm hooks) **cannot be confirmed or denied without a decompiler on an unpacked image or a live post-TLS IAT dump**.

Do **not** redesign CorvusExec's armor around aa39fe18's "zero-offense" story. Treat the Potassium model as "hidden-offense" and plan a live IAT snapshot (post-TLS, pre-first-call) if the comparison is load-bearing.

## Session cleanup

Session was auto-invalidated after `provider_unavailable` on `binary_overview`. `close_binary` not reachable — session already closed by REA. No snapshot to write (no deep provider was ever bound).

## File offsets used (for re-verification)

- TLS dir file off `0x48dd00`
- LoadConfig file off `0x48db80`
- IAT file off `0x3ea200`
- EntryPoint file off `0x3d6590`
- Imports file off `0x4d8a2c` (parsed by REA into `tool-results/mcp-rea-inspect_pe_imports-1794647967366.txt`)
