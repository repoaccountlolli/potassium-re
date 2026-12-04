# F162 STATUS

**Started:** 2026-11-29
**Scope:** First 12 of 36 PEB-walk hash lookup sites (seed, hash)→API resolution.
**Binary:** `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll`
**Depends on:** F51 (identified 36 PEB walks with per-site FNV-1a seed+hash).
**Status:** IN PROGRESS

## Plan
1. Open REA binary.
2. Byte-search for PEB walk pattern `65 48 8B 04 25 60 00 00 00` (mov rax, gs:[0x60]) to enumerate sites.
3. For first 12 occurrences: extract preceding/following `imm32` loads = seed + target hash.
4. Compute FNV-1a-32 of candidate Win32 APIs with each site's seed; match.
5. Write final deliverable.
