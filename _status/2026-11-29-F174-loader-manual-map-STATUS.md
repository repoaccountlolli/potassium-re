---
fork: F174
scope: loader.exe → Potassium.dll manual-map call sequence
status: COMPLETE — premise FALSIFIED
started: 2026-11-29
finished: 2026-11-29
binaries-opened-this-session:
  - Potassium.exe  28,502,528 B  SHA256 f598bb944f5b83171dddd29e2633c1be0e37c9e9b1ae7d22d41d4843897259d1
  - Decompiler.exe  2,788,352 B  SHA256 eb9cdc2394b3a807de2edb19d7dc1b8115227e4bc5686a93cd9f712de5b4952f
---

F174's hypothesis ("walk the VirtualAlloc-copy-reloc-IAT-DllMain pipeline in loader.exe") is false: Potassium ships NO manual-mapper. Neither Potassium.exe (WebView2 UI, 517 imports/28 DLLs) nor Decompiler.exe (console RPC bytecode-compile sidecar, 210 imports) has the byte signatures of the pipeline. Potassium.exe is missing VirtualAlloc, VirtualAllocEx, WriteProcessMemory, CreateRemoteThread, NtMapViewOfSection, FlushInstructionCache, RtlAddFunctionTable — every classical manual-map primitive except VirtualProtect. The 4 XOR-0xC4 single-byte-op candidate sites disassemble to data noise (`in/out/iretd/int1` ring-0 opcodes). Zero cross-references to Potassium.dll's DllMain@0x1803D7190 exist as literals inside Potassium.exe. Zero embedded PE payloads inside Potassium.exe.

Full report + follow-up scopes in sibling 2026-11-29-F174-loader-manual-map.md.
