# F08 status — entropy map whole-file @ 4KB

- status: DONE
- binary: `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll` (10,548,736 bytes = 0xA0F000)
- samples pulled: 2576 @ 4KB summary + 161 @ 64KB complete + 1296 @ 4KB complete over non-zero payload
- deliverable: `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F08-entropy-map.md`
- key finding: 50% of file is zero-pad tail (0x510000→EOF); non-zero payload mean entropy ≈6.0 (code-like); only 3×4KB blocks exceed entropy 7.5, all in `.rdata` around 0x415000–0x432000; `.text` at 4KB does NOT read as packed by Shannon entropy
