STATUS: COMPLETE
scope: FUN_18022a890 full walk — callers, trigger conditions, message string, exit code
started: 2026-11-29
finished: 2026-11-30
corrections:
  - prior-fork "anti-tamper panic" framing REFUTED
  - FUN_18022a890 is a std::function handler (JSON command dispatcher: type ∈ {token, run, config})
  - MessageBox+ExitProcess branch exists but fires ONLY on malformed JSON (`*p[0]==0 && !has '{'`)
  - exit code = 0 (literal to ExitProcess)
  - no CRC, no IsBeingDebugged, no module-list walk, no VirtualQuery trigger
byte-cites:
  - entry 0x18022a890 (5624 B, 183 BBs, /GS prolog via DAT_1804decc0)
  - caller FUN_18022bee0 at 0x18022cc75 (lea rax, FUN_18022a890 operand)
  - std::function install: state+0x588 via FUN_1801241f0
  - vtable DAT_180485b28 (XOR-C4 decoded: 8 slots, sibling 0x18022A7C4 at slot[7])
  - .data xref 0x180507a10 = handler-array RVA slot (likely CFG guard-fids or static register table)
  - MessageBoxA via FNV-1a seed 0x158423A9 / hash 0xACC4F3B8 (matches F51/F162)
  - ExitProcess via FNV-1a seed 0x4E81C8D2 / hash 0xE97FCB37 (matches F51/F162)
  - stack-string JSON vocab: 0x65707974 "type", 0x6e656b6f74 "token", 0x6e7572 "run", 0x6769666e6f63 "config", 0x61746164 "data"
  - FNV-64 field hashes: 0xcb0af25fd8dffa05, 0xc20cccaa7a293be (2 uses each)
follow-ups-for-sibling-forks:
  - decode 144-byte Caesar panic message (positional XOR decoder)
  - decode 42-byte FUN_18022bee0 dispatch key
  - formally identify 0x180507a10 table (CFG guard-fids vs. static register array)
  - map FUN_180121e30 / FUN_1801241f0 / FUN_18022cce0 IPC dispatcher internals
no commits.
