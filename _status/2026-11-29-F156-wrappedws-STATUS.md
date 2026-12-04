---
fork: F156
scope: WrappedWebSocket Potassium-own class deep walk
status: DONE (PARTIAL — see FINAL §7)
started: 2026-11-29
completed: 2026-11-29
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
final: 2026-11-29-F156-wrappedws.md
---

## Summary

- **Bare vtable/RTTI TD for `WrappedWebSocket`: ABSENT.** Confirmed via byte search for the 23-byte
  Caesar+5-encoded bare mangled name (`.?FABwfuujiBjgXthpjy@@\0`) across all 5,375,288 loaded bytes:
  **0 matches, complete=true** (evidence `ev_8ca45d266a29a6d1060df75d231fccc8978b159291ad532c8d7a3ca335483999`).
- **`WrappedWebSocket` is non-polymorphic** — F77's "Potassium-own vtable class" tag was a
  misclassification (F77 enumerated class names appearing in TDs, not classes with vtables).
- **Connect method proven by demangled lambda TDs**, 6+ across 3 `.data` clusters
  (0x1804E0F0x cluster A, 0x1804E7D5x cluster B, 0x1804E934x cluster C). Signature:
  `bool WrappedWebSocket::Connect(std::string url)`, registers
  `std::function<void(std::unique_ptr<ix::WebSocketMessage> const&)>` OnMessage callback.
- **Phase-C implication:** zero-vtable wrapper matches Potassium's YARA-invisible posture by construction.

## What I could NOT do (byte-citing, not guessing)

- Vtable slot walk — no vtable exists.
- Connect method body disasm + instance layout — blocked by XOR-0xC4 obfuscation of `.rdata`
  pointer tables (Ghidra's `xrefs` tool returns empty on every `.data` TD VA I tested).
- Class size + ctor/dtor VAs — same blocker.
- Followup F156b spawned conceptually: offline XOR-C4 decrypt + pointer-grep to find Connect body.

## Deliverables

- `2026-11-29-F156-wrappedws.md` — FINAL report (11 sections, ~230 lines)
- `2026-11-29-F156-wrappedws-STATUS.md` — this file

## Binary

Target left open at fork end; sibling REA session may close via `close_binary`. Binary SHA256
confirmed `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233`, never modified.
