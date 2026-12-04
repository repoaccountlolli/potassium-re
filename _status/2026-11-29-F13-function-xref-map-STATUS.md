# F13 STATUS

- Fork: F13 (function xref map)
- State: **DONE**
- Final: `2026-11-29-F13-function-xref-map.md`

Progress:
- [x] REA open_binary
- [x] list_procedures summary → 7,514 total procs
- [x] get_call_graph(DllMain, forward) → 98 nodes, 190 edges
- [x] get_call_graph(TLS callback, forward) → 183 nodes, 476 edges
- [x] get_call_graph(cb-install containing proc, forward) → 66 nodes, 99 edges
- [x] union + in-degree histogram → 334 nodes, 762 edges, 331 non-root procs
- [x] identified top-20 hubs (byte-cited from procedure_assembly)
- [x] identified 3 roots (DllMain, TLS CB, cb-install proc)
- [x] Phase C implications written
- [x] REA close_binary

Coverage: 4.4 % of Ghidra procedures (334/7,514). Remainder behind Enigma + indirect dispatch (expected per ground-truth §2).
