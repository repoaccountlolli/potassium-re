---
date: 2026-11-29
fork: F09
scope: Enigma/VMP unpacker entry signature search
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
verdict: **plan premise falsified** — body is NOT Enigma/VMP/Themida packed
tool: Ghidra 12.1.4 via REA
---

# Potassium.dll — Enigma/VMP unpacker search (F09)

## 1. One-line verdict

**No commercial packer. No VM dispatcher. Body is normally-compiled MSVC code wrapped in XOR-0xC4 metadata obfuscation + one 64KB encrypted `.rdata` blob.** The plan's "Enigma-packed body" wording — repeated in `Plans/2026-11-29-potassium-copy-pivot.md` §0 ("Potassium's active body is Enigma-packed, unreadable at rest") and §7 Non-goals — is **wrong**. The body IS readable at rest; obfuscation is per-string / per-metadata, not per-function.

## 2. Evidence table

| Signal | Observed | Expected if Enigma-packed | Expected if VMP-packed |
|---|---|---|---|
| Section names | `.text .rdata .data .pdata .rsrc .reloc` (6 standard MSVC) | Often preserves names in stealth mode | `.vmp0` / `.vmp1` typically present |
| Plaintext `"enigma"` / `"EnigmaProtector"` / `"EP_"` | **0 hits** | Usually leaks runtime loader strings | n/a |
| XOR-0xC4 `"enigma"` (`a1 aa ad a3 a9 a5`) | **0 hits** anywhere in image | — | — |
| Plaintext `"VMProtect"` | **0 hits** | — | Often leaks via SDK stubs |
| XOR-0xC4 `"VMProtect"` (`92 89 94 96 97 b0 a1 a0 b7`) | **0 hits** | — | — |
| `.vmp` substring | **0 hits** | — | Present for section names |
| Plaintext `"Themida"` | **0 hits** | — | — |
| **File-wide entropy** | **4.1726** over 10,548,736 bytes (161 × 64KB blocks) | 7.0–7.9 continuous over the packed region | 7.0–7.9 continuous over .vmp sections |
| Continuous high-entropy run inside .text (file offset 1024..4096000) | **None.** All 63 blocks in this window classified low/medium | Multi-MB high run | Multi-MB high run |
| **Procedures identified by Ghidra** | **7,514** | Dozens, mostly tiny stubs | Dozens, mostly tiny stubs |
| `jmp rax` (`FF E0`) hits | 84 across 4.1MB .text, distributed inside normal functions (tail-indirect calls, vtable dispatch) | Hundreds clustered in one dispatcher loop | Same |
| `48 8B 04 CA FF E0` (table-indexed VM-dispatch) | **0 hits** | — | Classic VMP shape |
| `48 8B 04 C8 FF E0` (variant) | **0 hits** | — | — |

Numbers from this session:
- segments + sizes: `mcp__rea__list_segments` → .text spans 0x180001000..0x1803EAE00 (4,103,680 bytes)
- procedure count: `mcp__rea__binary_overview` → `procedure_count: 7514`
- entropy: `mcp__rea__inspect_byte_entropy` whole file → `file_entropy: 4.1726`; `top_runs`:
  - LOW run @ offset `5308416..10548736` (length `5240320` = **~5MB of trailing zero/sparse padding**)
  - HIGH run @ offset `4653056..4718592` (length `65536` = **single 64KB high-entropy block inside .rdata**)

## 3. The one high-entropy region

Single 64KB block, file offset `0x470000..0x480000` (4,653,056..4,718,592).

That file range sits past the end of `.text` (file end of .text ≈ 0x3EAE00) and inside `.rdata` (VA range `0x1803EB000..0x1804DD800`). Approximate VA mapping (.rdata delta from this session's data isn't precisely byte-pinned, but is close to `+0x1000`): the block falls near VA **~0x180471000..0x180481000** inside `.rdata`.

Interpretation: an encrypted data blob, not code. Candidates:
- Encrypted UNC function table / Luau VM init table (will be decrypted on first use)
- A ciphertext container (RC4 / AES state + ciphertext), possibly decrypted by one of the readable functions
- Compressed/compressed-then-encrypted bytecode

Decrypting this blob is a side quest, not a packer unwrap. One readable procedure somewhere in the 7,514 reads/writes to it — finding that procedure is Fork F08's entropy-map work + xref hunting, not F09's remit.

## 4. What this means for the pivot plan

The plan's phase-C design assumes you must match a *packed-body posture*. Reality is the OPPOSITE: Potassium is readable compiled MSVC. Its invisibility to YARA is NOT from being packed, it is from:

1. **Imports table** — heavy XOR-0xC4 on IMPORT descriptor Name RVAs, LoadConfig dir, TLS dir, Debug dir (see `2026-11-29-posture-ground-truth.md` §3)
2. **Strings** — XOR-0xC4 on every ASCII/UTF-16 literal (Fork F05's domain)
3. **No syscall stubs** — the 7,514 procedures use normal `call qword ptr [IAT_slot]`, zero `0F 05` syscall gadgets in .text (Fork F06's verification pending; byte-pattern search for `0F 05` would confirm)
4. **No TLS callback metadata** — the TLS directory IS present but XOR-0xC4'd so the on-disk directory bytes look like garbage to a static parser
5. **One small encrypted blob** @ VA ~0x180471000 (the 64KB high-entropy run) — probably a lookup table decrypted lazily
6. **Posture-layer scrubbing** (0 exports, 0 plaintext IAT strings, 0 CFG metadata)

All of the above are achievable by **a post-link scrub pass** on normal MSVC output. NO packer, NO virtualization, NO unpacker-entry function.

## 5. There is no "unpacker entry" to RE

Scope F09 was defined as: *"The unpacker/VM-dispatcher entry function must be readable (something has to kick off the decryption)."* That premise is false. There is no unpacker because there is no packed body. The TLS callback @ VA `0x1803B3418` (noted in posture ground-truth §7a, Fork F03's scope) likely handles IAT late-binding + metadata restoration — but that is **lazy IAT resolution + XOR-C4 undo**, not Enigma/VMP unpack. The scope of what TLS CB does is Fork F03's job, not mine; what I can confirm from F09 is **the TLS CB is NOT a decompression/VM-boot routine**, because there is nothing to decompress and no VM to boot.

## 6. Byte-cited absence (negative evidence inventory)

What I tried and what returned **empty**:

| Operation | Pattern | Blocks searched | Hits |
|---|---|---|---|
| `search_strings` literal | `enigma` (case-insensitive) | full image | 0 |
| `search_strings` literal | `VMProtect` (case-insensitive) | full image | 0 |
| `search_strings` literal | `EnigmaProtector` (case-insensitive) | full image | 0 |
| `search_strings` literal | `.vmp` (case-insensitive) | full image | 0 |
| `search_strings` literal | `EP_` (case-sensitive) | full image | 0 |
| `search_strings` literal | `Themida` (case-insensitive) | full image | 0 |
| `search_bytes` | `a1 aa ad a3 a9 a5` (XOR-C4 of "enigma") | 8 blocks (5,375,288 bytes) | 0 |
| `search_bytes` | `92 89 94 96 97 b0 a1 a0 b7` (XOR-C4 of "VMProtect") | 8 blocks (5,375,288 bytes) | 0 |
| `search_bytes` | `48 8b 04 ca ff e0` (classic VM dispatcher) | 8 blocks | 0 |
| `search_bytes` | `48 8b 04 c8 ff e0` (dispatcher variant) | 8 blocks | 0 |

All counts verified from `normalized_result.matches` fields this session. Full image coverage reported by each tool call with explicit block list.

## 7. Open follow-ups that F09 does not own

- Fork F03 (TLS callback body) — walk the TLS CB @ VA `0x1803B3418` and confirm what it actually does (my prediction: XOR-0xC4 metadata undo + IMPORT descriptor Name RVA reconstruction, running before DllMain).
- Fork F08 (entropy map) — pin the exact VA range of the 64KB high-entropy blob @ file offset `0x470000` and find its xref.
- Fork F06 (syscall / `0F 05` sweep, if that exists in the 25-fork cohort) — verify 0 syscall stubs in .text.
- Someone — xref into VA ~`0x180471000` to find the function that reads/decrypts the blob. If that function is one of the 7,514 identified ones, it's byte-readable; port its approach to Phase C.

## 8. Phase-C implication (one line)

**Drop any "clone the Enigma unpacker" wording from the pivot plan. The posture-clone work is: post-link XOR-0xC4 scrub + strip exports + strip TLS CFG metadata + 1 export (or 0).** No decompressor to reimplement. This simplifies Phase C from "match a packed posture" to "match a scrubbed-but-normal posture", which is strictly easier and more auditable.

## 9. Session hygiene

Binary opened via `mcp__rea__open_binary` at start of this fork; live document id `target-e3a333838daa.dll`. Closing now.
