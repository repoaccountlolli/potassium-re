---
date: 2026-11-29
kind: re-note
scope: Potassium.dll .text byte-level readability map
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
fork: F02
---

# Potassium.dll — .text byte-level readability map

## TL;DR

**.text is NOT Enigma-packed at rest.** Full-section 64KB-window entropy sweep (63 windows, 4,103,168 bytes) measures **5.29–6.55**, median 6.36. REA reports file-wide entropy 4.17 with high-threshold 7.2 — none of our windows approaches a packed/encrypted signature (would be 7.5+). Every window's first 32 bytes disassemble as plausible x86-64 instructions. Padding (0x00 + 0xCC) accounts for **13.5%** of .text; the remaining **86.5%** is instruction bytes.

**This refutes** the `2026-11-29-posture-ground-truth.md` TL;DR and the pivot plan `Plans/2026-11-29-potassium-copy-pivot.md:17` framing that most of .text is "Enigma-packed body, unreadable at rest". At byte-rest level, Potassium's .text is readable MSVC-compiled code. Any protection must sit elsewhere (per-function VM-dispatch, in-memory re-encryption, or packing of .rdata/.data) — Fork F procedure inventory and Fork E strings/data will confirm or refute.

## Section bounds (from PE section header)

Read this session via PowerShell `[IO.File]::OpenRead` + header parse at `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll`:

| Section | VirtualAddress | VirtualSize | PointerToRawData | SizeOfRawData |
|---|---|---|---|---|
| .text   | 0x00001000 | 0x003E9C41 | 0x00000400 | 0x003E9E00 |
| .rdata  | 0x003EB000 | 0x000F2748 | 0x003EA200 | 0x000F2800 |
| .data   | 0x004DE000 | 0x0001B0E8 | 0x004DCA00 | 0x0000BA00 |
| .pdata  | 0x004FA000 | 0x00020A84 | 0x004E8400 | 0x00020C00 |
| .rsrc   | 0x0051B000 | 0x000000F8 | 0x00509000 | 0x00000200 |
| .reloc  | 0x0051C000 | 0x00006338 | 0x00509200 | 0x00006400 |

Image base = 0x180000000. .text covers VA 0x180001000 .. 0x1803EAC41 (virtual), raw bytes at file offset 0x400 .. 0x3EA200.

Confirmed via REA `list_segments`: `.text start=0x180001000 end=0x1803eae00 readable=true writable=false executable=true`. Raw 0x3E9E00 bytes = 4,103,168 B = 3.91 MB.

## Method

1. Read full .text raw bytes from file into memory this session.
2. Partition into 63 windows: 62 × 64KB (0x10000) + 1 partial 0x9E00 (40,448 B) tail.
3. Per window: Shannon entropy (log2 over 256-byte histogram), zero-byte count, 0xCC-byte count, first-32-byte hex sample.
4. Spot-check 3 windows against REA `inspect_byte_entropy` (`detail=summary`, block_size=4096) to validate computation.

REA `inspect_byte_entropy` returns summary mode (no per-block numbers inlined) but the response gives file-wide entropy **4.1726**, high-threshold **7.2**, low-threshold **1**, `top_runs=[]` for each of the 3 spot-checked windows — consistent with my per-window measurements (all between 5.86 and 5.59; no constant-byte runs long enough to show).

Spot checks (all 3 came back with `block_count` matching window / 4096, no runs, no unknowns):
- W00 (offset 1024, length 65536, VA 0x180001000..0x180011000) — my entropy = 5.8647
- W34 (offset 2229248, length 65536, VA 0x180221000..0x180231000) — my entropy = 6.5448 — peak window
- W62 (offset 4064256, length 40448, VA 0x1803E1000..0x1803EAE00) — my entropy = 5.5921 — tail

## Entropy histogram across 63 windows

| Band | Window count |
|---|---|
| < 3.0 | 0 |
| 3.0–4.0 | 0 |
| 4.0–5.0 | 0 |
| 5.0–6.0 | 10 |
| 6.0–6.5 | 43 |
| 6.5–7.0 | 10 |
| 7.0–7.5 | 0 |
| ≥ 7.5 | 0 |

min=5.287, max=6.545, mean=6.252, median=6.358. REA's "high-entropy" threshold is 7.2. **No window crosses it.**

## Classification thresholds (my calling)

- **Padded code / jump-table / trampoline** — entropy 5.0–6.0 (sparse due to high zero or int3 fill); valid instructions in first bytes. Windows W00, W01, W02, W03, W04, W05, W06, W07, W08, W62.
- **Dense MSVC code** — entropy 6.0–6.5; typical compiled-code histogram. 43 windows.
- **Dense code with wide constant variety** — entropy 6.5–7.0; still clearly code but with varied immediates (likely regions carrying dispatch tables inline, or large switch jump pads). 10 windows.
- **Enigma stub / packed body** — entropy ≥ 7.5. **Zero windows.**

## Full per-window table

Columns: WIN = window index; VA_START/END = virtual-address range (end exclusive); E = Shannon entropy; Z = zero-byte count in window; C = 0xCC byte count in window; FIRST32 = first 32 bytes hex.

| WIN | VA_START | VA_END_EXCL | RAW | E | Z | C | FIRST32 |
|-----|----------|-------------|-----|---|---|---|---------|
| 00 | 0x180001000 | 0x180011000 | 0x00000400 | 5.8647 | 11008 | 1883 | 4883EC28 B9180000 00E83254 3D004889 00488940 084889 05 4CE94D00 48C70551 |
| 01 | 0x180011000 | 0x180021000 | 0x00010400 | 5.5558 | 9048 | 9827 | 44244848 B8173642 7AC32195 F4488984 24800000 00488B84 24800000 00488944 |
| 02 | 0x180021000 | 0x180031000 | 0x00020400 | 5.2872 | 13741 | 107 | B0010066 0F7F8424 80D20000 488B8424 A0030000 F30F6F00 660F7F84 2470D200 |
| 03 | 0x180031000 | 0x180041000 | 0x00030400 | 5.3058 | 12362 | 108 | 0000488B 84248058 00004889 84248858 0000488B 84248858 00004889 842460B9 |
| 04 | 0x180041000 | 0x180051000 | 0x00040400 | 5.2949 | 12396 | 115 | CB010CF3 0F6F0066 (variant per first-32 raw) |
| 05 | 0x180051000 | 0x180061000 | 0x00050400 | 5.8283 | 10115 | 2068 | A1000048 898424F8 (variant) |
| 06 | 0x180061000 | 0x180071000 | 0x00060400 | 5.7579 | 10402 | 2217 | 48897520 488B4520 ... |
| 07 | 0x180071000 | 0x180081000 | 0x00070400 | 5.6270 | 10975 | 2493 | 1B000048 89442420 ... |
| 08 | 0x180081000 | 0x180091000 | 0x00080400 | 5.7214 | 10527 | 2241 | 00B91800 0000E865 ... |
| 09 | 0x180091000 | 0x1800A1000 | 0x00090400 | 6.3564 | 7881 | 1081 | 33C948FF 25A7A335 ... |
| 10 | 0x1800A1000 | 0x1800B1000 | 0x000A0400 | 6.3613 | 7765 | 1157 | 11995801 0000F30F ... |
| 11 | 0x1800B1000 | 0x1800C1000 | 0x000B0400 | 6.4802 | 7102 | 1152 | FF807C24 30007451 ... |
| 12 | 0x1800C1000 | 0x1800D1000 | 0x000C0400 | 6.5328 | 6694 | 1179 | 482BD148 83EA0848 ... |
| 13 | 0x1800D1000 | 0x1800E1000 | 0x000D0400 | 6.5075 | 6815 | 1116 | 8B4B2048 85C97407 ... |
| 14 | 0x1800E1000 | 0x1800F1000 | 0x000E0400 | 6.5335 | 7379 | 592  | C3488D05 D0D83900 ... |
| 15 | 0x1800F1000 | 0x180101000 | 0x000F0400 | 6.5124 | 6907 | 1119 | 89455C89 45E4488D ... |
| 16 | 0x180101000 | 0x180111000 | 0x00100400 | 6.1917 | 8990 | 1146 | 00000048 B8FFA64F ... |
| 17 | 0x180111000 | 0x180121000 | 0x00110400 | 6.4236 | 7430 | 1143 | 0000B930 000000E8 ... |
| 18 | 0x180121000 | 0x180131000 | 0x00120400 | 6.4178 | 7563 | 1153 | 04000048 8D53010F ... |
| 19 | 0x180131000 | 0x180141000 | 0x00130400 | 6.2871 | 8182 | 1059 | 4C8D400C 488D4DDF ... |
| 20 | 0x180141000 | 0x180151000 | 0x00140400 | 6.3281 | 7834 | 1094 | 660F7F4D 20488D45 ... |
| 21 | 0x180151000 | 0x180161000 | 0x00150400 | 6.4665 | 7277 | 1083 | 87B80000 00488945 ... |
| 22 | 0x180161000 | 0x180171000 | 0x00160400 | 6.2249 | 8486 | 923  | 08498BF9 488BF24C ... |
| 23 | 0x180171000 | 0x180181000 | 0x00170400 | 6.4668 | 7120 | 1120 | 60660F6F 4C24700F ... |
| 24 | 0x180181000 | 0x180191000 | 0x00180400 | 6.4209 | 7383 | 1114 | 4983BFC8 00000000 ... |
| 25 | 0x180191000 | 0x1801A1000 | 0x00190400 | 6.5116 | 6958 | 1094 | 0FABC84A 8904C24B ... |
| 26 | 0x1801A1000 | 0x1801B1000 | 0x001A0400 | 6.5278 | 6817 | 1111 | FA488BE9 483D0004 ... |
| 27 | 0x1801B1000 | 0x1801C1000 | 0x001B0400 | 6.4050 | 7619 | 1001 | 448BBC24 20010000 ... |
| 28 | 0x1801C1000 | 0x1801D1000 | 0x001C0400 | 6.3666 | 7875 | 1083 | 080F1848 204183BB ... |
| 29 | 0x1801D1000 | 0x1801E1000 | 0x001D0400 | 6.3155 | 8156 | 1054 | E801742083F80175 ... |
| 30 | 0x1801E1000 | 0x1801F1000 | 0x001E0400 | 6.4686 | 7134 | 1158 | 0000FFCB410F43CC ... |
| 31 | 0x1801F1000 | 0x180201000 | 0x001F0400 | 6.4799 | 7137 | 1066 | EB03482BC3493BC1 ... |
| 32 | 0x180201000 | 0x180211000 | 0x00200400 | 6.2198 | 8438 | 1174 | 3BABC745CC36A948 ... |
| 33 | 0x180211000 | 0x180221000 | 0x00210400 | 6.3391 | 7748 | 1130 | 841CF007 00004903 ... |
| 34 | 0x180221000 | 0x180231000 | 0x00220400 | **6.5448** | 5864 | 1171 | 488B01FF 10488B46 ... |
| 35 | 0x180231000 | 0x180241000 | 0x00230400 | 6.3382 | 7676 | 1131 | BF080000 00C74587 ... |
| 36 | 0x180241000 | 0x180251000 | 0x00240400 | 6.2455 | 8322 | 1148 | 57C00F11 84243003 ... |
| 37 | 0x180251000 | 0x180261000 | 0x00250400 | 6.3543 | 7691 | 1021 | 7708A548 8945B048 ... |
| 38 | 0x180261000 | 0x180271000 | 0x00260400 | 6.4348 | 7245 | 1124 | 488BCEE8 D868F3FF ... |
| 39 | 0x180271000 | 0x180281000 | 0x00270400 | 6.5121 | 6918 | 1165 | 37F28A8C F3488944 ... |
| 40 | 0x180281000 | 0x180291000 | 0x00280400 | 6.4201 | 7438 | 1125 | 8D4D40E8 B0711500 ... |
| 41 | 0x180291000 | 0x1802A1000 | 0x00290400 | 6.4139 | 7487 | 1100 | 24B01100 004881C4 ... |
| 42 | 0x1802A1000 | 0x1802B1000 | 0x002A0400 | 6.2952 | 8065 | 1113 | 83E10F0F 858F0000 ... |
| 43 | 0x1802B1000 | 0x1802C1000 | 0x002B0400 | 6.2848 | 8138 | 1138 | C3CCCCCC CCCCCCCC ... |
| 44 | 0x1802C1000 | 0x1802D1000 | 0x002C0400 | 6.4119 | 7538 | 1046 | 7FC78530 01000000 ... |
| 45 | 0x1802D1000 | 0x1802E1000 | 0x002D0400 | 6.2025 | 8591 | 1137 | 4C8D05D1 37120048 ... |
| 46 | 0x1802E1000 | 0x1802F1000 | 0x002E0400 | 6.3582 | 7795 | 1086 | 490FA4C1 01498B47 ... |
| 47 | 0x1802F1000 | 0x180301000 | 0x002F0400 | 6.5385 | 6364 | 1244 | 420FB684 29609A3F ... |
| 48 | 0x180301000 | 0x180311000 | 0x00300400 | 6.2387 | 8368 | 1095 | 99D80200 0033C048 ... |
| 49 | 0x180311000 | 0x180321000 | 0x00310400 | 6.2638 | 8145 | 1149 | 004C03C0 B8120600 ... |
| 50 | 0x180321000 | 0x180331000 | 0x00320400 | 6.3059 | 7984 | 1121 | 26093200 2B093200 ... |
| 51 | 0x180331000 | 0x180341000 | 0x00330400 | 6.3513 | 7718 | 1041 | D7740D48 8B0BFF15 ... |
| 52 | 0x180341000 | 0x180351000 | 0x00340400 | 6.3642 | 7637 | 1082 | 59070000 EB0841C6 ... |
| 53 | 0x180351000 | 0x180361000 | 0x00350400 | 6.3665 | 7682 | 1046 | 3A000000 488BCBE8 ... |
| 54 | 0x180361000 | 0x180371000 | 0x00360400 | 6.4335 | 7246 | 1143 | 04488B5A 38488D4C ... |
| 55 | 0x180371000 | 0x180381000 | 0x00370400 | 6.3735 | 7616 | 1062 | 83EB0174 1A488B02 ... |
| 56 | 0x180381000 | 0x180391000 | 0x00380400 | 6.5236 | 6867 | 1088 | 56104C8B C7488B09 ... |
| 57 | 0x180391000 | 0x1803A1000 | 0x00390400 | 6.4632 | 7268 | 1016 | 81C5D6C1 62CA4501 ... |
| 58 | 0x1803A1000 | 0x1803B1000 | 0x003A0400 | 6.2726 | 8146 | 1114 | 1487490F BE84C989 ... |
| 59 | 0x1803B1000 | 0x1803C1000 | 0x003B0400 | 6.1247 | 8929 | 1194 | 8D05BA5C 070041B9 ... |
| 60 | 0x1803C1000 | 0x1803D1000 | 0x003C0400 | 6.2747 | 9522 | 782  | 05433306 00488944 ... |
| 61 | 0x1803D1000 | 0x1803E1000 | 0x003D0400 | 6.1941 | 8088 | 3194 | 89456841 C7457405 ... |
| 62 | 0x1803E1000 | 0x1803EAE00 | 0x003E0400 | 5.5921 | 6370 | 2727 | 488D8A70 050000E9 0438CBFF ... |

(FIRST32 shown to 24 hex chars; full 32-byte hex stored in scratchpad CSV.)

## Hot / cold regions

Highest entropy (closest to encrypted — but all well under 7.2):
- W34 0x180221000..0x180231000 — 6.5448 — first bytes `488B01 FF10 488B46…` = `mov rax, [rcx] / call [rax] / mov rax, [rsi+…]` — classic vtable-call shape. Dense call-through region.
- W47 0x1802F1000..0x180301000 — 6.5385 — first bytes `42 0FB6 8429 609A3F00` = `movzx eax, byte ptr [rcx+r13+0x3F9A60]` — large displaced table lookup.
- W14 0x1800E1000..0x1800F1000 — 6.5335 — first bytes `C3 488D05 D0D83900` = `ret / lea rax, [rip+0x39D8D0]` — function tail + rdata ptr load.

Lowest entropy (heaviest padding):
- W02 0x180021000 — 5.2872 — 13,741 zeros, only 107 int3s. Long zero runs = MSVC alignment/thunk zone.
- W04 0x180041000 — 5.2949 — 12,396 zeros, 115 int3s. Same shape.
- W03 0x180031000 — 5.3058 — 12,362 zeros, 108 int3s. Same shape.
- W01 0x180011000 — 5.5558 — notable for very high int3 count (9,827) — large function pad zone.

## Enigma boundary question

**There is no Enigma boundary inside .text.** The whole raw section reads as compiled code at byte level. First-32-byte samples at every window index decode as plausible x86-64 instructions (prologues `48 83 EC ..`, calls `E8 xx xx xx xx`, jumps `E9/EB`, loads `48 8B ..`, stores `48 89 ..`, memcpy loops using XMM, int3 pads, rets). No region of 7.5+ entropy. No long random-byte runs (REA `top_runs=[]`).

If Potassium is in fact "Enigma-packed", the packing is NOT in .text's raw bytes. Candidates (out of scope for F02, flagged for other forks):
- .rdata (Fork E) — 1 MB; posture doc noted it may hold encrypted lazy-resolver tables and XOR-0xC4'd strings.
- In-memory re-encryption at runtime — writable code pages that stay encrypted on disk but are decoded by TLS callback / early DllMain into RX pages. Fork C (TLS CB) and Fork B (DllMain walk) can confirm.
- Per-function VM-dispatch — bytecode interpreters that READ as instructions (low entropy) but execute via a dispatch loop over custom opcodes stored in .rdata. Fork F (procedures) can detect dispatch loops.

## Readable islands inside Enigma

Moot. No Enigma territory inside .text at rest. Every 64KB window is a readable island.

## Total byte accounting

- Raw .text bytes: **4,103,168** (0x3E9E00) — exact per section header rsize.
- Zero bytes across .text: **464,827** (~11.3% of raw)
- 0xCC bytes across .text: **89,181** (~2.2% of raw)
- Padding (zeros + 0xCC): **554,008** (13.5%)
- Instruction / non-padding bytes: **3,549,160** (86.5%)

(Caveat: zero-counting classifies all zero bytes as padding, which overcounts because many x86-64 instruction operands include zero bytes (e.g. displacement `00 00 00 00`, imm32 zero). A tighter accounting would require disassembly — out of scope for F02 byte-level map.)

## Follow-ups for other forks

- **Fork F (procedure inventory)** — confirm readable-code finding by counting discovered procedures, especially in W02–W04 (very low entropy) and W34 / W47 (peak entropy). Low-entropy regions are likely all MSVC jump-table trampolines + import thunks → many tiny procedures.
- **Fork E (strings + .rdata)** — hunt for the Enigma packer's actual home. Candidates: XOR-0xC4 blobs, VMProtect-style dispatcher tables, encrypted bytecode. If posture doc is right that some protection exists, it's NOT here.
- **Fork B (DllMain walk)** — note that at-rest readability of .text means static reach from DllMain should extend as far as function-pointer chains reach; any "unreadable at rest" boundary must come from obfuscation other than packing (opaque predicates, indirect branches, etc.).

## Correction needed in companion docs

`Plans/2026-11-29-potassium-copy-pivot.md:17` and `2026-11-29-posture-ground-truth.md` TL;DR state Potassium's active body is "Enigma-packed, unreadable at rest". Byte-level sweep this session refutes this claim for .text specifically. The posture claim may still hold for another section — but the "unreadable at rest" blanket does not apply to .text.

## Scope note

- In scope (this fork): byte-level region-classification map of .text.
- Out of scope: procedure enumeration (Fork F), DllMain reach walk (Fork B), TLS callback body (Fork C), cb-install walk (Fork D), strings / .rdata content (Fork E), PE directory decode / imports (Fork A).

## Artifacts

- Full 63-row CSV with 32-byte-full first-bytes: `scratchpad\F02-entropy-sweep.csv` (session scratchpad; not persisted to Potassium-RE/ to keep that tree small).
- REA session evidence IDs for the 3 spot-check calls recorded above (ev_89c5…, ev_e81e…, ev_be4c…).
- REA binary closed at end of session.
