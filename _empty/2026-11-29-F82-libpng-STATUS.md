# F82 libpng presence - STATUS

COMPLETE 2026-11-29 (fork F82)

Verdict: **libpng NOT linked**. The image decoder Potassium carries is **stb_image.h** (single-header multi-format: PNG/JPG/BMP/PSD/TGA/GIF/HDR/PIC/PNM). Full stb_image error-string dictionary byte-cited at XOR-0xC4 `0x00488500–0x00488B00`.

F07's "libpng statically linked" line is **corrected** by F82.

See `2026-11-29-F82-libpng.md` for byte-cites, decoded strings, and Phase-C implications.
