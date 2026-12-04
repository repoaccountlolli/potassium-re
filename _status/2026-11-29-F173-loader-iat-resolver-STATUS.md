---
status: done
fork: F173
topic: loader.exe IAT XOR-C4 resolver
started: 2026-11-29
finished: 2026-11-30
outcome: premise-falsified
binary_studied: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Decompiler.exe
sha256: eb9cdc2394b3a807de2edb19d7dc1b8115227e4bc5686a93cd9f712de5b4952f
---

PREMISE FALSIFIED.

`Decompiler.exe` is **NOT** the Potassium loader. It is `luau-lifter` — a Rust-built
Luau bytecode decompiler dev-tool. Byte evidence:

- **0** `xor byte[reg], 0xC4` instructions in 2 MB of `.text` (scanned ModRM 80 3?)
- **0** hits for any XOR-key decoding of `ntdll` / `NtMapViewOfSection` / `OpenProcess` /
  `VirtualAllocEx` / `CreateRemoteThread` / `Potassium` / `RobloxPlayerBeta` /
  `LdrLoadDll` (255 keys tested)
- **0** plaintext or UTF-16LE hits for `Potassium`, `Potassium.dll`, `Potassium.exe`,
  `Roblox`, `RobloxPlayerBeta`
- IAT has no cross-process APIs (`OpenProcess`, `VirtualAllocEx`, `VirtualProtectEx`,
  `WriteProcessMemory`, `CreateRemoteThread`, `NtMapViewOfSection` — all absent)
- `OpenProcessToken` + `AdjustTokenPrivileges` paired with `SeLockMemoryPrivilege` string
  (not SeDebugPrivilege) → mimalloc huge-pages, not injection
- 15 occurrences of `luau-lifter`, 55 `.cargo`, 41 `.rustup`, Rust crates
  (rayon, petgraph, indexmap, fixedbitset, mimalloc) scattered through `.rdata`

Full byte-cited report in `2026-11-29-F173-loader-iat-resolver.md`.

Likely actual loader = Potassium.dll's own DllMain shell at `0x1803D7190` (self-injector
pattern; F51 showed 36 inline PEB walks + FNV-1a custom-seed dispatch already) — or a
separate `Potassium.exe` sibling not present in this install snapshot (the folder
`Potassium.exe.WebView2\` in the install root hints such an exe once lived here).
