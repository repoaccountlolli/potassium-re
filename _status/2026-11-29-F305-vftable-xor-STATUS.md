---
date: 2026-11-29
fork: F305
scope: vftable XOR-0xC4 obfuscation full audit
status: RUNNING
build: BUILD-A (10,548,736 B) — matches F274's byte-cited AstExpr vftable VAs
---

Walk plan:
1. Open BUILD-A in REA, pefile for raw section bytes.
2. Read 10 known Potassium-own vftables (F274 AstExpr* VAs), check per-byte XOR 0xC4 against expected pointer shapes.
3. Read 10 known CryptoPP vftables (from F155 RTTI), check encoding.
4. Read 10 known nlohmann/STL vftables, check encoding.
5. Walk TLS callback body at `0x1803F3418` for XOR-decode loop.
6. Enumerate `.rdata` for XOR-C4 sentinel bands + boundary markers.
7. Report encoding uniformity / scope / Phase C recipe.
