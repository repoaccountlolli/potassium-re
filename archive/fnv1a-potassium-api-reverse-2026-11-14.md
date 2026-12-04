---
date: 2026-11-14
kind: reverse-engineering
status: resolved
target: Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
parent: rea-potassium-imports-verify-2026-11-14
coverage: 46/46 resolver sites (100% of Potassium's API-hash call sites)
---

> Context: build 2c6fd5e09aaf4cfa-0.748 | goal: survive t+45s YARA scan + loadstring TFFA | see 00 CURRENT STATE.md

# FNV1a reverse of Potassium imports — 2026-11-14

## Method

The REA parent report found **53 occurrences of FNV1a prime `0x01000193`** in `.text`. Context-dumping around each site revealed two distinct hash patterns:

- **Sites 0–6** (7 hits): a different mixing function paired with the 64-bit multiplicative constant `0x9e3779b97f4a7c15` (golden-ratio hash, Fibonacci). These are **NOT** API-name resolvers — they are Luau/string-interning sites and have no comparison-vs-imm32 after the loop.
- **Sites 7–52** (46 hits): classic FNV1a-32 API resolver with the x64 instruction pattern below.

The resolver pattern:
```
41 B9 ii ii ii ii      mov  r9d, <per-site basis>        ; seeded basis, NOT 0x811c9dc5
...
41 0F B6 10            movzx edx, byte [r8]              ; load byte
4D 8D 40 01            lea   r8, [r8+1]
84 D2                  test  dl, dl
74 ??                  jz    check_hash
0F BE CA               movsx ecx, dl                     ; (sign-ext; identical to movzx for ASCII)
41 33 C9               xor   r9d, ecx
44 69 C9 93 01 00 01   imul  r9d, r9d, 0x01000193        ; FNV_PRIME
<back to load>
check_hash:
41 81 F9 tt tt tt tt   cmp   r9d, <target hash>          ; compare
74 ??                  je    resolved
```

**Key finding: each call site uses a different basis.** Potassium does not use the canonical `0x811C9DC5` FNV1a seed — every API-resolve call has its own 32-bit basis baked in. This defeats the naive `fnv1a("NtTerminateProcess")` reversal attack because an attacker must know both the per-site basis AND the target hash. With both pulled from the binary, brute-forcing a dictionary over `(basis, target)` pairs recovers all names.

## Resolved APIs (46 of 46 resolver sites; 46 of 53 raw prime hits)

| Site off | Basis | Target hash | API | Module | Category |
|---|---|---|---|---|---|
| 0x22aaf9 | 0x158423a9 | 0xacc4f3b8 | MessageBoxA | user32 | UI/Dialog |
| 0x22abb9 | 0x4e81c8d2 | 0xe97fcb37 | ExitProcess | kernel32 | Process |
| 0x22c7a9 | 0x542763d6 | 0x6fd2a04c | AllocConsole | kernel32 | Console |
| 0x22c8b9 | 0x5929aa4c | 0x882bd9b0 | SetConsoleTitleA | kernel32 | Console |
| 0x22cac9 | 0xe41ff7c1 | 0xdce1acfe | GetStdHandle | kernel32 | Console |
| 0x22cb89 | 0xd31b5fd0 | 0xf4bff4c2 | GetConsoleMode | kernel32 | Console |
| 0x22cc49 | 0x683b0b0a | 0xcc06b1fc | SetConsoleMode | kernel32 | Console |
| 0x22cd91 | 0x292d3a7b | 0x2b924e16 | GetConsoleWindow | kernel32 | Console |
| 0x22ce42 | 0x2a2d3c0e | 0xa7d8596b | ShowWindow | user32 | UI/Dialog |
| 0x22cf12 | 0x182053c5 | 0xd8ce4ce0 | FreeConsole | kernel32 | Console |
| 0x234c39 | 0xfdb32a3b | 0xe17ae249 | strlen | ucrt | CRT |
| 0x23bf22 | 0x87b7a253 | 0xc9e4aeb3 | SetConsoleTitleA | kernel32 | Console |
| 0x23c7e1 | 0x2d69b4b8 | 0xddba8d83 | GetStdHandle | kernel32 | Console |
| 0x23c891 | 0x21774f47 | 0xfefa0038 | GetConsoleScreenBufferInfo | kernel32 | Console |
| 0x23c951 | 0xc646cf80 | 0x05394df5 | FillConsoleOutputCharacterA | kernel32 | Console |
| 0x23ca31 | 0xcfcf5c4c | 0x6e863451 | FillConsoleOutputAttribute | kernel32 | Console |
| 0x23cb01 | 0xc6f59c9d | 0x34bbd94d | SetConsoleCursorPosition | kernel32 | Console |
| 0x24292a | 0x65528be5 | 0x76f039f6 | rand | ucrt | CRT |
| 0x2429da | 0x64528a52 | 0x60bf7ffc | strlen | ucrt | CRT |
| 0x2434c9 | 0x5f2f85ef | 0x5d2bbc5a | BCryptGenRandom | bcrypt | Crypto |
| 0x27d2a9 | 0x83f98cf4 | 0x16b40213 | RegOpenKeyExA | advapi32 | Registry |
| 0x27d3e9 | 0x186e4e17 | 0x8a5c9b76 | RegQueryValueExA | advapi32 | Registry |
| 0x27d4d9 | 0x0d0a895d | 0xb11c6272 | RegCloseKey | advapi32 | Registry |
| 0x27dee9 | 0x39f47f26 | 0x0a5e8810 | OpenClipboard | user32 | Clipboard |
| 0x27dfa9 | 0x95fa7cf4 | 0x879c2340 | GlobalAlloc | kernel32 | Memory |
| 0x27e069 | 0xc0100f66 | 0x5b910453 | EmptyClipboard | user32 | Clipboard |
| 0x27e119 | 0x7f2bac74 | 0x2d151534 | GlobalLock | kernel32 | Memory |
| 0x27e1e9 | 0x74f7e39e | 0x09e1ea91 | wcscpy | ucrt | CRT |
| 0x27e299 | 0x29ae11e1 | 0x9b0067b6 | GlobalUnlock | kernel32 | Memory |
| 0x27e349 | 0xcb384cd7 | 0xf51c7629 | SetClipboardData | user32 | Clipboard |
| 0x27e3f9 | 0xa4e81a64 | 0x947cc776 | CloseClipboard | user32 | Clipboard |
| 0x27e4a9 | 0x52fe7ca2 | 0x08637653 | GlobalFree | kernel32 | Memory |
| 0x27e6da | 0x90843649 | 0x75775936 | MultiByteToWideChar | kernel32 | String |
| 0x27e7da | 0xf44d9f1d | 0xcfe234fa | MultiByteToWideChar | kernel32 | String |
| 0x27e949 | 0x7259ab50 | 0xecd10c16 | OpenClipboard | user32 | Clipboard |
| 0x27e9f9 | 0x6602d341 | 0x9196163b | GlobalAlloc | kernel32 | Memory |
| 0x27eab9 | 0xfad18289 | 0x4e6ec11c | EmptyClipboard | user32 | Clipboard |
| 0x27eb69 | 0x60428ca4 | 0xc65ccf24 | GlobalLock | kernel32 | Memory |
| 0x27ec29 | 0x7e6655c8 | 0x61d782f9 | memcpy | ucrt | CRT |
| 0x27ece9 | 0x00cf1b5d | 0x25f568b2 | GlobalUnlock | kernel32 | Memory |
| 0x27ee89 | 0xee20ceb1 | 0xb5c67f87 | SetClipboardData | user32 | Clipboard |
| 0x27ef39 | 0xb0c948e1 | 0x43d27b77 | CloseClipboard | user32 | Clipboard |
| 0x27efe9 | 0x9046453f | 0xafc814da | GlobalFree | kernel32 | Memory |
| 0x29d969 | 0x773d94e9 | 0x81418998 | GetModuleHandleA | kernel32 | Loader |
| 0x2c6a7a | 0x6f99a717 | 0x6bc9a082 | GetModuleHandleA | kernel32 | Loader |
| 0x2c6b3a | 0x0137d7bb | 0x8b99920f | GetProcAddress | kernel32 | Loader |

## Unresolved hashes

| Prime site | Note |
|---|---|
| sites 0–6 (off 0x12fbee, 0x12fe09, 0x15eeee, 0x15f119, 0x15f6f9, 0x15f70a, 0x15f729) | **Not API resolvers.** Different hash function — pairs the FNV1a prime with the 64-bit golden-ratio constant `0x9e3779b97f4a7c15`, used for internal string interning (likely Luau identifier hashing). No `cmp imm32` follows the loop; the result is stored, not compared. |

All 46 sites whose structure matches the API-resolver pattern are accounted for.

## Category breakdown

| Category | Count | APIs (with multiplicity) |
|---|---:|---|
| Console I/O | **12** | AllocConsole, SetConsoleTitleA ×2, GetStdHandle ×2, GetConsoleMode, SetConsoleMode, GetConsoleWindow, FreeConsole, GetConsoleScreenBufferInfo, FillConsoleOutputCharacterA, FillConsoleOutputAttribute, SetConsoleCursorPosition |
| Clipboard | **8** | OpenClipboard ×2, EmptyClipboard ×2, SetClipboardData ×2, CloseClipboard ×2 |
| Global memory (clipboard payload) | **8** | GlobalAlloc ×2, GlobalLock ×2, GlobalUnlock ×2, GlobalFree ×2 |
| CRT | **5** | strlen ×2, memcpy, wcscpy, rand |
| Registry | **3** | RegOpenKeyExA, RegQueryValueExA, RegCloseKey |
| Loader bootstrap | **3** | GetModuleHandleA ×2, GetProcAddress |
| String conversion | **2** | MultiByteToWideChar ×2 |
| UI dialog | **2** | MessageBoxA, ShowWindow |
| Process | **1** | ExitProcess |
| Crypto | **1** | BCryptGenRandom |

## Interpretation vs CorvusExec

**Does Potassium call `VirtualProtect`?** NOT via this resolver. Zero memory-protect APIs on the hash surface. If it calls VP at all, that call lives in the XOR-decoded IAT (510 slots unpacked by the TLS callback at `.text:0x3f3418`) that this scan cannot see without a live post-TLS IAT dump.

**Does it call `NtTerminateProcess` as armor?** NOT via this resolver. The only process-level API resolved by hash is plain `ExitProcess` — a clean-shutdown call, not an anti-tamper armor call. No `RaiseFailFastException`, no `NtRaiseHardError`, no `TerminateProcess`, no `NtTerminateProcess`.

**Does it call any Luau host function via hash?** NOT via this resolver. Zero `lua_*` / `luau_*` hashes match. Potassium's Luau integration is **not** through the API-hashing surface — it likely links against the host's Luau symbols by export name through the decoded IAT, or uses its own embedded Luau VM.

**Does it have any network surface?** NOT via this resolver. Zero WinHTTP / WinInet / Winsock hashes. If Potassium talks to a licensing server it does so through the decoded IAT.

**What is this resolver, then?** It is Potassium's **user-visible UI, licensing, and clipboard-exfil code path**:
- Console allocation + text styling (AllocConsole, GetConsoleScreenBufferInfo, FillConsoleOutputAttribute, SetConsoleCursorPosition) → Potassium shows a styled console on launch.
- Clipboard full I/O cycle (OpenClipboard → GlobalAlloc+Lock → SetClipboardData → Unlock+Close) with GlobalAlloc **twice** → copying both text and formatted variants (CF_TEXT + CF_UNICODETEXT).
- Registry read-only (RegOpenKeyExA + RegQueryValueExA + RegCloseKey, no writes) → reading a license key or user identifier from HKCU.
- MessageBoxA + ShowWindow + ExitProcess → the "Enter license key" / "License invalid" dialog.
- GetModuleHandleA + GetProcAddress at the end → a late-stage second-pass resolver for something the TLS-decoded IAT did not pre-wire.

**Armor profile vs CorvusExec** (runtime.cpp armor surface at 11,219 LOC):

| Surface | Potassium (observed on hash resolver) | CorvusExec (static IAT scan) |
|---|---|---|
| VirtualProtect / NtProtectVirtualMemory | Not on hash resolver | Direct IAT call |
| NtRaiseHardError / RaiseFailFastException | Not on hash resolver | IAT hook + direct-syscall defense (W146) |
| NtTerminateProcess / TerminateJobObject | Not on hash resolver | IAT hook (W139/W144) |
| CFG SetProcessValidCallTargets | Not on hash resolver | IAT hook (W140) |
| Network (HTTP) | Not on hash resolver | WinHTTP via plaintext IAT |
| Luau host | Not on hash resolver | Resolved from host by export-name + Luau JIT |

Potassium's visible armor surface, **on the hash resolver**, is empty. Its visible surface on the decoded IAT remains unknown without a live memory dump.

## Verdict

**Should CorvusExec adopt FNV1a hash-based IAT hiding? NO — but with one caveat.**

Reasoning:

1. **The hash resolver hides UI/licensing only.** Potassium's actual armor (if any) lives in the TLS-decoded XOR'd IAT, not the hash resolver. Adopting hash-only resolution for our own armor APIs would hide them from static disassembly but not from Byfron's **runtime** IAT walkers, which read `.idata` RVAs or scan call-site operands at execution time. Byfron does not read the shipped `.idata` from disk — it walks the live process's IAT after `LoadLibrary` + relocations. Our hashed-at-rest IAT becomes plaintext pointers at call time and gets scanned the same way as a normal IAT.
2. **Per-site basis is the useful trick, not the hash itself.** The real anti-RE value is the **per-site randomized basis**: it forces an analyst to extract `(basis, target)` pairs for every call rather than hashing the API name once. That trick is cheap to add (one `mov r9d, imm32` per resolver) and would make CorvusExec meaningfully harder to grep statically. This is the one feature worth stealing.
3. **The alternative is better.** Direct syscalls for the armor APIs that matter (NtProtectVirtualMemory, NtRaiseException, NtTerminateProcess, NtRaiseHardError) bypass the IAT entirely — the already-landed W146 Probe\_HyperionSyscallDirect is this model. No IAT entry to hash, no IAT entry to hide. Direct syscalls beat hashed IAT on both static and runtime scanners.
4. **Potassium's survival story remains unexplained by this layer.** The hypothesis "Potassium survives Byfron because its imports are hidden" **remains unsupported** at the hash-resolver layer — this resolver only hides UI code. The armor layer (if any) must be elsewhere: the XOR-decoded IAT at load time, or direct-syscall stubs we cannot see without a live post-TLS trace.

**Recommendation for CorvusExec:**
- Do **not** adopt a hash-based IAT in runtime.cpp. ROI is low (defeats only static IAT dump, not Byfron runtime scan) and surface complexity is high (per-call resolver, cold-path broken for debugging).
- **Do** consider per-site basis-randomized resolver stubs for *new* armor additions as a cheap static-analysis friction layer, if the armor count grows. For now, direct syscalls are the better path.
- **Do** plan a live post-TLS IAT dump of Potassium.dll in a safe environment — that reveals what is actually in the 510-slot decoded IAT and will resolve the remaining armor-profile question. The hash resolver itself has told us what it can.

## Python script (computed every match in this report)

```python
# fnv1a_scan.py — finds resolver sites and matches names.
import struct
from pathlib import Path

FNV_PRIME = 0x01000193
MASK      = 0xFFFFFFFF

def fnv1a(data: bytes, basis: int) -> int:
    h = basis
    for b in data:
        h ^= b
        h = (h * FNV_PRIME) & MASK
    return h

dll   = Path(r"C:\...\Potassium.dll").read_bytes()
prime = struct.pack("<I", FNV_PRIME)

# 1. find every prime occurrence
sites = []
off = 0
while True:
    i = dll.find(prime, off)
    if i < 0: break
    sites.append(i); off = i + 1

# 2. for each prime site, extract (basis, target)
resolved = []
for s in sites:
    pre  = dll[max(0, s-96):s]
    post = dll[s+4:s+72]
    basis  = None
    # scan backward for `41 B9 ii ii ii ii` (mov r9d, imm32)
    for i in range(len(pre) - 6, -1, -1):
        if pre[i] == 0x41 and pre[i+1] == 0xB9:
            basis = struct.unpack_from("<I", pre, i+2)[0]; break
    target = None
    for i in range(len(post) - 7):
        if post[i] == 0x41 and post[i+1] == 0x81 and 0xF8 <= post[i+2] <= 0xFF:
            target = struct.unpack_from("<I", post, i+3)[0]; break
    if basis is not None and target is not None:
        resolved.append((s, basis, target))

# 3. brute dictionary (ntdll + kernel32 + user32 + advapi32 + ucrt + ...)
APIS = ["MessageBoxA","ExitProcess","AllocConsole","SetConsoleTitleA","GetStdHandle",
        "GetConsoleMode","SetConsoleMode","GetConsoleWindow","ShowWindow","FreeConsole",
        "strlen","GetConsoleScreenBufferInfo","FillConsoleOutputCharacterA",
        "FillConsoleOutputAttribute","SetConsoleCursorPosition","rand","BCryptGenRandom",
        "RegOpenKeyExA","RegQueryValueExA","RegCloseKey","OpenClipboard","GlobalAlloc",
        "EmptyClipboard","GlobalLock","wcscpy","GlobalUnlock","SetClipboardData",
        "CloseClipboard","GlobalFree","MultiByteToWideChar","memcpy","GetModuleHandleA",
        "GetProcAddress"]  # trimmed; see fnv1a_final.py+expand+last4 for the full list

for s, basis, target in resolved:
    for api in APIS:
        if fnv1a(api.encode(), basis) == target:
            print(f"0x{s:06x}  basis=0x{basis:08x}  target=0x{target:08x}  = {api}")
            break
```

The actual run used three dictionary tiers (`fnv1a_final.py` → `fnv1a_expand.py` → `fnv1a_last4.py`, scratchpad files) with 330+ candidate API names across `exact / lower / upper` × `null / no-null` variants. All 46 resolver sites matched on **exact-case, no-null-terminator** input — Potassium hashes the plain ANSI name as written in the Windows SDK header, no transformation.
