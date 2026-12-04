# gap10b: who reads the 57 KB head of the 0x180470000 blob, and its encoding

Target: `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll`
SHA256 `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233` (sha256sum, this session). Size 10,548,736 B.
Tools: pefile 2024.8.26 + capstone 5.0.7 (Python 3.12). No REA.
Scripts (scratch, not durable): `C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\gap10b\` (`scan.py`, `datascan.py`, `indirect.py`).

## Verdict

1. **No reader of the head exists in Potassium.dll** at any static address form. 0 RIP-relative operands, 0 immediates, 0 displacements, 0 data-section pointers, 0 `.reloc` DIR64 slots, 0 RVA dwords in `.rdata` land in `0x180470000..0x18047e79b`. The head is not reachable from DLL code by any constant the DLL contains.
2. **The head is not XOR-0xC4 text and not an XOR-0xC4 pointer table.** This falsifies the F122 claim (`obfuscation/_sources/2026-11-29-F122-blob-470000-decode.md`, "pointer table / RTTI binary"): 0 aligned qwords in the head decode to image VAs.
3. **Encoding: unclassified.** Not any standard container (gzip, zlib, raw deflate, raw lzma1, LZ4 frame/block, zstd, bzip2, stb_compress). Not a uniform cipher output (strong byte-value skew, repeated 4-grams). No key found in the DLL. Verdict: **structured, non-uniform binary with an unknown coding; not verified as any named cipher or codec.**
4. **Where the head is read from is not determined by this DLL alone.** Candidates, none verified: (a) outer `Potassium.exe` (sha `f598bb94...`, not analyzed here; gap01 decode stub still UNVERIFIED), (b) a runtime-computed pointer that never appears as a constant in the DLL.

## 1. Reader search (this session)

Method: capstone over every function in `.pdata` (11,147 RUNTIME_FUNCTION entries, 913,854 instructions). Head = `[0x180470000, 0x18047e79c)`, tail = `[0x18047e79c, 0x180480000)`.

| Test | Result |
|---|---|
| RIP-relative memory operand (any mnemonic) into head | **0** |
| RIP-relative memory operand into tail | 740 (gap10 linear-sweep count was 757; both 0 into head) |
| Immediate equal to head VA or RVA `0x470000..0x47e79b` | **0** |
| Absolute displacement in head range | **0** |
| Immediate or displacement equal to `0xE79C` (head length = tail start − head start), +/-1 | **0** |
| `sub reg, imm` with imm `0x1000..0x20000` in functions that touch the tail | **0** |
| `.data` qword values in head range | **0** (3 hits total, all into tail: `0x1804de2d0 -> 0x18047f554`, `0x1804de770 -> 0x18047fa20`, `0x1804de7b0 -> 0x18047f938`; all three have DIR64 `.reloc` entries) |
| `.rdata` qword or RVA-dword values in head range | **0 / 0** |
| Head-range qwords in any section (`.text`, `.rdata`, `.data`, `.pdata`, `.rsrc`) | **0** beyond the three `.data` slots above. `.reloc` (12,328 DIR64 entries) was not scanned as data; its targets are the same qword values |

Note: the `.text` dword hits (27 of them) are disp32 fields of the LEA instructions into the tail, not pointers.

Closest reader found: static initializer `0x18000e790` (function containing `0x18000eabf`). Byte-cited excerpt from `.text`:

```
0x18000eab9: 41b804000000        mov r8d, 4
0x18000eabf: 488d15d6fc4600      lea rdx, [rip + 0x46fcd6]   ; -> 0x18047e79c (tail; decodes to "true")
0x18000eac6: 488d8d80010000      lea rcx, [rbp + 0x180]
0x18000eacd: e88e610800          call 0x180094c60
0x18000eae8: 41b805000000        mov r8d, 5
0x18000eaee: 488d15ef244700      lea rdx, [rip + 0x4724ef]   ; -> 0x180481fe4 (.rdata, past the 64 KB blob)
0x18000eaf5: 488d8da0010000      lea rcx, [rbp + 0x1a0]
0x18000eafc: e85f610800          call 0x180094c60
0x18000eb1d: 488d15f4094700      lea rdx, [rip + 0x4709f4]   ; -> 0x18047f518 (tail)
0x18000eb2b: e830610800          call 0x180094c60
0x18000eb34: f30f7f0564f64d00    movdqu [rip + 0x4df664], xmm0
0x18000eb47: b9a0020000          mov ecx, 0x2a0
0x18000eb4c: e8ef690800          call 0x180095540             ; allocator, size 0x2a0
0x18000eba6: e8a55d0800          call 0x180094950             ; per-item helper
```

`0x18000e790` is a static initializer: a sequence of `(rcx = std::string*, rdx = raw ptr, r8d = len)` calls into helper `0x180094c60`. Its constants (`cmp r8, 0xf`, `or rax, 0xf`, `cmp rax, 0x16`, `movabs rbp, 0x7fffffffffffffff`) match `std::basic_string` construct/assign with SSO capacity 15 and growth floor 22. Identification is by constants, not symbols. In its first ~200 bytes the helper has no XOR or other transform; it allocates and calls `0x1803d76b8` for the copy (not inspected). The initializer passes pointers into the tail only; no head pointer appears in it.

## 2. Decoder search

- `.text` has 5,232 `xor`, 2,916 `xorps`, 107 `pxor`. **Zero** of the `xor` family carry an immediate.
- **Zero** immediates in `.text` equal `0xC4`, and zero equal a repeated-C4 pattern (`0xC4C4C4C4`, `0xFFFFFFFFFFFFFFC4`, etc.). The 16 immediates with low byte `0xC4` are jump/call targets and four `movabs` constants (`0x3977a96a1f684dc4`, `0x7f05fd8d7fd6f3c4`, `0xc753c54c2d3e54c4`, `0xa7e78fdbe4d2f9c4`), none used as a key.
- Therefore **no immediate-keyed XOR-C4 decode loop exists in Potassium.dll**. A loop with the key held in a register was not excluded (not found by this scan).

Consequence, byte-cited: the tail raw bytes at `0x18047e79c` are `b0 b6 b1 a1 c4 c4 c4 c4 a7 a9 a5 b4 c4 c4 c4 c4` (file `0x46F200 + 0xE79C`). XOR-C4 gives `true\0\0\0\0cmap\0\0\0\0`. The DLL code at `0x18000eabf` passes that address with length 4 and treats the bytes as the string `true`. So the decode happens **before** DLL code runs, outside `.text`. This matches the prior master-index claim that an external loader decodes `.rdata` before DllMain (`2026-11-29-master-index.md` lines 177-189), which is not verified by this session beyond the tail evidence. The head is in the same `.rdata` section, so the same layer most likely applies to it (inference, not verified).

## 3. Head encoding tests

Head: 59,292 bytes, file `0x46F200..0x47D99B`. "XOR view" = raw XOR `0xC4`.

| Test | Raw | XOR-C4 view | Verdict |
|---|---|---|---|
| Text (printable runs >= 6 bytes) | 143 | 7,991 | Not text: no word structure in the XOR view. Reference: the XOR-C4 tail is clean text |
| Image-VA qwords (aligned) | 0 | 0 of 7,411 | Not a pointer table (refutes F122) |
| gzip `1f 8b` | 0 | 1 (not at offset 0-63) | No gzip stream at offsets 0-63 (zlib/gzip wrappers decode > 50 bytes nowhere there) |
| zlib `78 9c/da` | 0 | 0 | No |
| raw deflate / raw lzma1 (offsets 0-63) | none decode > 50 B | none | No |
| zstd `28 b5 2f fd`, bzip2 `BZh`, LZ4 frame `04 22 4d 18` | 0 | 0 | No |
| LZ4 raw block (offsets 0-63, own decoder) | no decode | no decode | No |
| stb_compress `57 bc 00 00` | 0 | 0 | No (layout source: nothings/stb `deprecated/stb.h`, as in gap10) |
| RC4, single-byte key 0-255, first 4 KB | best 104 printable-run bytes | (same test on XOR view not run) | No key in 0-255 gives text. Keys not read from the binary, so no larger key space tested |
| Single-byte XOR, add, sub, rol, ror (all keys) | Best scores are band artifacts: keys 160-182 give ~20,400 printable-run bytes vs 669 for `os.urandom` | | Not text. Score tracks the skew in the byte histogram, not words |
| Periodic XOR key length 1-64 (index of coincidence) | no period | | (from gap10, not re-run) |
| Position-dependent XOR (`b ^ (i & 0xff)`, `b - (i & 0xff)`) | entropy 7.997 / 7.997 | | No |
| Positional phases mod 2/4/8/16 | flat entropy 7.33-7.42 per phase | | No fixed stride |

Statistics that a uniform cipher output would not show:

- Byte histogram: all 256 values present, but top 16 values cover 26.6% of bytes (uniform: 6.25%). Peaks at `0x80-0x8F` (10.8%), `0xC0-0xCF` (18.8%), `0xE0-0xEF` (14.2%).
- Hi-nibble entropy 3.598 / 4.0; lo-nibble 3.959 / 4.0. Bit 7 set in 77.8% of bytes.
- XOR-C4 view has small-value bias: `0x00` 2,124, `0x01` 1,141, `0x02` 1,196 occurrences (`0xC4`, `0xC5`, `0xC6` in raw).
- 4-gram repeats: 2,782 repeated positions; top 4-gram `ffe50000` (45) in XOR view, mostly from NUL and 0x01 runs. Non-NUL 8-gram repeats: 32, max 9. Random expectation ~0.4 total.
- Lag equality (XOR view): lag 1 = 0.0252, lag 16 = 0.0130, lag 256 = 0.0098 (random 0.0039). Structure exists, not period-16 or period-256 blocks.
- Recurring marker: byte `0x66` appears in the XOR view at many fixed-spacing points (e.g. `66 bd 0b`, `66 c0 08`, `66 b8 1a`, `66 d9 06`, `66 cb 23`). Not interpreted; could be a record delimiter or a coincidence of the skew.

Cipher classification:
- AES-CTR, ChaCha20: **not testable** without key. Their output would fail the histogram and repeat tests above, so they are unlikely unless the plaintext was itself skewed in a way the cipher preserved, which block ciphers do not do.
- RC4: 1-byte-key sweep negative. Larger keys not read from the binary, so not tested.
- Caesar / affine / XOR per-byte: any single-byte bijection leaves entropy unchanged (7.4152 for every key tested), so entropy cannot tell these apart. Only the printable-run test and the shape of the histogram were used, and neither identifies a transform.
- stb_compress, deflate-family, LZ4, zstd, bzip2: refuted by magic and by decode attempts above.

Remaining classification: **entropy-coded or bit-packed custom format, or a cipher over skewed plaintext with a key not in the file.** Not verified as any of these.

## 4. Head bytes

Raw (file `0x46F200`, VA `0x180470000`), first 256 B:

```
c14e45b6a263e2e73b28c7c04673e4d94377e6c5e7c5a094d0ecc7c040953a36a4c5a8a274d4ff3f3a35c5a1c5891d8aa59989dbdbeefdfdef1982c4c63b213b0fc625469de6dec4e9469fede7d5e7f1c2c3f7c3e7f3af67cfa27cdee3c9d1c523986eced0a279cfe58583a279c8e31ad3d12367c5999291d1cde683f8faa204cc4745e699c66a46459dbbc2e4e78c12c2e4f79f82c1e7c3d3e7e3464aa093c8a50acea201d2ed83875593434393568892a20fe7edf891cb59575759d5a583a215dee73b16c63d4661e4e085e1cc8624cda210d3e1d7e405985ecea213d3e30ae5dd0651eb9df99172cfa21dc2e73b42c78846afe6d8c4fa994fcc85c3cc9164
```

XOR-C4 view, first 256 B (hex | ASCII):

```
0x180470000  05 8a 81 72 66 a7 26 23 ff ec 03 04 82 b7 20 1d 87 b3 22 01 23 01 64 50 14 28 03 04 84 51 fe f2  |...rf.&#...... ...".#.dP.(...Q..|
0x180470020  60 01 6c 66 b0 10 3b fb fe f1 01 65 01 4d d9 4e 61 5d 4d 1f 1f 2a 39 39 2b dd 46 00 02 ff e5 ff  |`.lf..;....e.M.Na]M..*99+.F.....|
0x180470040  cb 02 e1 82 59 22 1a 00 2d 82 5b 29 23 11 23 35 06 07 33 07 23 37 6b a3 0b 66 b8 1a 27 0d 15 01  |....Y"..-.[)#.#5..3.#7k..f..'...|
0x180470060  e7 5c aa 0a 14 66 bd 0b 21 41 47 66 bd 0c 27 de 17 15 e7 a3 01 5d 56 55 15 09 22 47 3c 3e 66 c0  |.\...f..!AGf..'......]VU.."G<>f.|
0x180470080  08 83 81 22 5d 02 ae 82 81 59 7f 06 20 23 48 d6 06 20 33 5b 46 05 23 07 17 23 27 82 8e 64 57 0c  |..."]....Y.. #H.. 3[F.#..#'..dW.|
0x1804700a0  61 ce 0a 66 c5 16 29 47 43 91 57 87 87 57 92 4c 56 66 cb 23 29 3c 55 0f 9d 93 93 9d 11 61 47 66  |a..f..)GC.W..W.LVf.#)<U......aGf|
0x1804700c0  d1 1a 23 ff d2 02 f9 82 a5 20 24 41 25 08 42 e0 09 66 d4 17 25 13 20 c1 5c 9a 0a 66 d7 17 27 ce  |..#...... $A%.B..f..%. .\..f..'.|
0x1804700e0  21 19 c2 95 2f 59 3d 55 b6 0b 66 d9 06 23 ff 86 03 4c 82 6b 22 1c 00 3e 5d 8b 08 41 07 08 55 a0  |!.../Y=U..f..#...L.k"..>]..A..U.|
```

The XOR-C4 view is not text and not a pointer table (section 3). It is shown only as the most likely runtime view, under the layer inferred in section 2.

## 5. Corrections to prior notes

- F122 (`obfuscation/_sources/2026-11-29-F122-blob-470000-decode.md`): "pointer table / RTTI binary" for the head is **refuted**. The head holds 0 image-VA qwords under XOR-C4. The ixwebsocket string claim applies to the tail only.
- `2026-11-29-master-index.md` (lines 94, 349 and gap10 notes): the head's "stb_compress" and "ixws vocab" claims are not supported for the head.
- gap10 "no LEA refs to head" is **confirmed** here with a second, independent sweep, and extended to every operand form.

## 6. Not verified / next steps

1. **Outer `Potassium.exe`** (sha `f598bb944f5b83171dddd29e2633c1be0e37c9e9b1ae7d22d41d4843897259d1`, image base `0x140000000`): scan `.text` for imm/disp constants `0x470000`, `0x46F200` (file offset), `0x180470000`, and `0x47E79C`; and for a `xor [reg], reg8` loop. Gap01 found no `xor` with `0xC4` by literal bytes; a capstone walk with register-held key is still open.
2. **Runtime reader**: if the outer exe passes a head pointer, it lives in a DLL global or heap object. Only a live access trace (memory watchpoint on the head pages) finds it. Not run here: no live arms without the owner's go, and this DLL work is static.
3. **Cipher key**: none read from the DLL. Keys, if any, come from the outer exe or the runtime. No cipher is classified without one.
