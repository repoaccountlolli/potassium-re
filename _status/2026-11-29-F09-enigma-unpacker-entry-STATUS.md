---
status: done
finished: 2026-11-29
fork: F09
scope: Enigma/VMP unpacker entry signature search
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
verdict: NO packer; plan premise "Enigma-packed body" FALSIFIED
final: 2026-11-29-F09-enigma-unpacker-entry.md
---

# F09 — DONE

## Verdict (one line)

**Potassium is NOT Enigma / VMP / Themida packed.** Body is normally-compiled MSVC (7,514 readable procedures, file entropy 4.1726, no `.vmp` sections, no dispatcher bytes). Invisibility comes from XOR-0xC4 metadata scrub + 1 small encrypted .rdata blob + posture strip. No unpacker-entry to RE; Phase C simplifies.

See [`2026-11-29-F09-enigma-unpacker-entry.md`](2026-11-29-F09-enigma-unpacker-entry.md) §2 for the evidence table and §4 for the Phase-C implication.
