---
date: 2026-11-29
kind: fork-status
fork: F10
scope: P → gS producer backward-caller chain
status: DONE
---

# F10 status — P → gS producer chain

See final file `2026-11-29-F10-p-to-gs-producer-chain.md`.

Steps:
1. [DONE] Open Potassium.dll in REA — sha256 e3a3338...
2. [DONE] resolve_containing_procedure — FUN_180342380 owns preresume install; FUN_18034bb50 owns userthread+interrupt installs (in a non-contiguous gap Ghidra misses)
3. [DONE] procedure_callers — **zero** callers on either installer; address bytes also absent anywhere in the image
4. [DONE] Static-reach limit byte-cited: single `mov r?, [rcx+0x18]` resolver at install prologue
5. [DONE] FINAL written

Headline findings:
- P → gS = `*(rcx + 0x18)`, one instruction, both installers identical offset
- Zero inbound references at rest — call flow reconstructed only by Enigma unpacker
- 4 NEW slot writes vs plan §1 (0x6A0=120000, 0x700=&FUN_180342B80, 0x6B0=0, 0x710 option table)
- **Caveat**: the installed handlers (FUN_180343AE0, FUN_180342B80) look like statically-linked libcurl FTP state machine, not Luau VM. Plan §1 anchors may be a false positive. Flag before Phase C.
