---
fork: F178
scope: build timeline reconstruction — PE/Rich/Debug/Export/POGO/cert timestamps + linker version reconcile
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: E3A333838DAA64D2433324FA17CBB5A26F6583AD48C7B9087C88B1ED7AD22233
size: 10,548,736 bytes
status: COMPLETE
completed: 2026-11-29
---

F178 complete. Deliverable at `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F178-build-timeline.md`.

**Headline findings:**
- PE TimeDateStamp @ file-offset `0x120` = `79 F3 F4 6A` LE = `0x6AF4F379` = **2026-11-11 23:00:09 UTC** (parent's "2026-10-19" wrong).
- MSVC linker **14.51** (0x0E, 0x33 @ offsets 0x132/0x133) = **VS2022 17.14-17.15**. F120 correct, F61 wrong.
- Debug dir **fully XOR-0xC4 encoded**: 2 entries decoded as **POGO** (Type 13, 852 B @ RVA 0x49FC04) + **ILTCG** (Type 14, zero-size). No CODEVIEW/PDB entry.
- **No exports, no Authenticode cert, no VERSIONINFO, empty `<assembly>` manifest** (0x91 bytes). Maximally anti-fingerprinted.
- **Rich header 14 entries**, dominant prodid 0x87FA build 260 count 215 + 0x8DA4 build 265 count 182. Build cluster 253-265 corroborates VS2022 17.14-17.15.
- **Zero `__DATE__`/`__TIME__` macro leaks** (plain or XOR-C4).

Fork one-shot complete. Binary file read only; no persistent REA session.
