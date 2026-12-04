# F68 — VirtualAlloc/VirtualProtect/VirtualFree STATUS

**DONE 2026-11-29.**

Headline: Potassium.dll has **zero** direct or GetProcAddress-resolved calls to `VirtualAlloc`, `VirtualProtect`, `VirtualFree`, `VirtualQuery`, `Nt*VirtualMemory`, `Zw*VirtualMemory` at rest. Not in IAT (26 descriptors XOR-C4 decoded, all api names walked); not as plain strings; not as XOR-C4 strings; not as GetProcAddress argument strings (13 GPA sites decoded, every target named).

All page-protection work is loader-territory; Potassium's own body never flips RWX. See `2026-11-29-F68-valloc.md` for full table.
