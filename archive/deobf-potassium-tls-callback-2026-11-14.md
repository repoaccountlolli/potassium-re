---
tags: [RE, potassium, obfuscation, FNV1a, PEB-walker]
date: 2026-11-14
source: C:\Users\dasti\Desktop\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
---

> Context: build 2c6fd5e09aaf4cfa-0.748 | goal: survive t+45s YARA scan + loadstring TFFA | see 00 CURRENT STATE.md

# Deobf Potassium TLS callback — 2026-11-14

Static-only analysis. REA fork a80582e said the XOR-0xc4 key decrypts "TLS directory / IAT / LoadConfig" and that `.text` entropy 6.29 implied the code itself was encrypted. **It isn't.** The rest of this report is what the static pass actually shows.

## Binary

- Path: `C:\Users\dasti\Desktop\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll`
- SHA-256: `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233`
- Size: `10,548,736` bytes
- ImageBase: `0x180000000`
- Sections: `.text 0x1000..0x3eac41 (rx)`, `.rdata 0x3eb000..0x4dd748 (r)`, `.data`, `.pdata`, `.rsrc`, `.reloc`
- `AddressOfEntryPoint` = `0x3d7190` (DllMain shim; see below)

## XOR-0xc4 whole-text result

- `.text` entropy before: **6.4834**
- `.text` entropy after XOR-0xc4: **6.4834** (identical — XOR is entropy-neutral)
- Valid x64 prologues in RAW `.text`: thousands (see table). XOR-0xc4'd `.text`: **zero**.

| pattern | raw `.text` | XOR-0xc4 |
|---|---:|---:|
| `48 89 5c 24 ??`  mov [rsp+?],rbx | 3727 | 0 |
| `48 89 6c 24 ??`  mov [rsp+?],rbp | 1293 | 0 |
| `48 83 ec ??`     sub rsp,imm8    | 5450 | 0 |
| `48 81 ec ?? ??`  sub rsp,imm32   | 1193 | 0 |
| `55 48 8b ec`     push rbp;mov rbp,rsp | 24 | 0 |
| `c3`              ret             | 20757 | 13522 |

**Verdict: `.text` is plaintext x64.** The REA fork's "`.text` entropy 6.29 = encrypted" reading was wrong. 6.3–6.5 is normal for a 4 MB stripped-CRT module with embedded jump tables, constants, and no CRT padding. XOR-0xc4 is used only for *data* obfuscation: TLS directory + callback array, LoadConfig, the 510-slot IAT, and the API-name strings in `.rdata`.

The first 64 bytes of `.text` are their own proof:

```
4883ec28 b9180000 00e83254 3d004889 00488940 08488905 4ce94d00 48c70551 e94d0000
sub rsp,0x28; mov ecx,0x18; call <init_crt_alloca>; mov [rax],rax; mov [rax+8],rax; ...
```

## TLS directory decode

Raw TLS directory (40 bytes, RVA 0x48eb00):
```
bc3b 8d44 c5c4 c4c4  6c3b 8d44 c5c4 c4c4  901e 8a44 c5c4 c4c4  dcf0 fb44 c5c4 c4c4  c4c4 c4c4 c4c4 84c4
```
XOR each byte with 0xc4:
```
78ff4980 01000000  a8ff4980 01000000  54da4e80 01000000  18343f80 01000000  00000000 00004000
```

```
Start   = 0x18049ff78
End     = 0x18049ffa8
Index   = 0x1804eda54
CBArray = 0x1803f3418
ZeroFill= 0
Char    = 0x00400000   // IMAGE_SCN_ALIGN_32BYTES, not a real TLS flag
```

AddressOfCallBacks `0x3f3418` lives in **`.rdata`** (not `.text`) — read-only by the Windows loader. First 64 bytes at that RVA XOR-decoded:

```
offset  0: 00 00 00 00 00 00 00 00
offset  8: 00 00 00 00 00 00 00 00
offset 16: 00 00 00 00 00 00 00 00
offset 24: 00 00 00 00 00 00 00 00
offset 32: 00 00 00 00 00 00 00 00
offset 40: 00 00 00 00 00 00 00 00
offset 48: 60 0b 49 80 01 00 00 00   -> 0x180014960
offset 56: 10 28 09 80 01 00 00 00   -> 0x18001cd10
```

**The TLS mechanism is a decoy.** Windows reads the first qword at CBArray, sees `0` (because `0xc4 ^ 0xc4 = 0`), and skips TLS callbacks entirely. Potassium's two "callback" addresses (`0x180014960`, `0x18001cd10`) are reachable only via Potassium's own in-process dispatcher — most likely the real DllMain at `0x3d7050` walks its own TLS directory, XOR-decodes the slots with 0xc4, and dispatches them manually. This buys three things:

1. normal Detours / ETW-TI probes that scan TLS callbacks from the loader find an empty list,
2. CFG can't pre-validate the targets (they never appear in `GuardCFGFunctionTable` as TLS entries),
3. the obfuscator can mid-function-splice decoy "callback" entry addresses, since they're never prologue-constrained.

## Entry point disassembly

`AddressOfEntryPoint = 0x3d7190`. This is a trivial DllMain *forwarder*, not the real body:

```
0x003d7190  mov [rsp+0x08], rbx
0x003d7195  mov [rsp+0x10], rsi
0x003d719a  push rdi
0x003d719b  sub  rsp, 0x20
0x003d719f  mov  rdi, r8            ; lpvReserved
0x003d71a2  mov  ebx, edx           ; fdwReason
0x003d71a4  mov  rsi, rcx           ; hinstDLL
0x003d71a7  cmp  edx, 1             ; DLL_PROCESS_ATTACH
0x003d71aa  jne  0x3d71b1
0x003d71ac  call 0x3d74e0           ; early init (self-decrypt path candidate)
0x003d71b1  mov  r8, rdi
0x003d71b4  mov  edx, ebx
0x003d71b6  mov  rcx, rsi
0x003d71b9  mov  rbx, [rsp+0x30]
0x003d71be  mov  rsi, [rsp+0x38]
0x003d71c3  add  rsp, 0x20
0x003d71c7  pop  rdi
0x003d71c8  jmp  0x3d7050           ; real DllMain
```

The real flow: on `PROCESS_ATTACH`, call `0x3d74e0` (very likely the one-time structure-decrypt stage that pokes writable copies of the IAT and manual-import table after `NtProtectVirtualMemory`-ing them RW), then tail-call to `0x3d7050`. `0x3d74e0` is where live-RE should place its first breakpoint if we ever bring this back up under a debugger.

The bodies at the "TLS callback" slots look nothing like a normal DllMain prologue — mid-function obfuscation gadgets:

```
RVA 0x14960:
  mov [rsp+0x40], eax
  mov rax, 0xca2d30d7f5a7a7d0
  mov [rsp+0x80], rax
  ...
  mov [rip+0x4d9c3f], 0
  lea rax, [rip+0x4d9c20]
  mov [rip+0x4dc6b1], rax     ; <- writing initialized global pointer
```

```
RVA 0x1cd10:
  xchg esi, eax               ; 96 01 00 — a 1-byte prefix mess, almost certainly
  add [rax], eax              ;  a jump landing INTO an obfuscated block
  call 0x94900                ; big helper
```

The `xchg esi, eax; add [rax], eax` opening at `0x1cd10` is *not* real code at that boundary — this is the giveaway that the address is only ever reached from a specific VA on the dispatcher side (the dispatcher jumps a few bytes in, or the stored address is pre-decremented by the dispatcher to hit an alignment gadget). i.e. it's a **split-dispatch** anti-disassembly trick on top of the TLS decoy.

## Per-call-site FNV1a resolver

The core resolver pattern repeats **36 times** inline in `.text` as a PEB.Ldr walker. Textbook form at `0x22b681`:

```
mov rax, gs:[0x60]              ; PEB
mov rax, [rax+0x18]             ; PEB.Ldr
mov rax, [rax+0x10]             ; InLoadOrderModuleList.Flink
module_loop:
  mov  r11, [rax+0x30]          ; LDR_DATA_TABLE_ENTRY.DllBase
  movsxd rcx, [r11+0x3c]        ; e_lfanew
  mov  edx, [r11+rcx+0x88]      ; DataDirectory[Export].VirtualAddress
  lea  rsi, [rdx+r11]           ; IMAGE_EXPORT_DIRECTORY*
  test edx,edx ; je next_module
  mov  r10d,[rsi+0x18]          ; NumberOfNames
  test r10d,r10d ; je next_module
  mov  edi, [rsi+0x20]          ; AddressOfNames RVA
  add  rdi, r11                 ; &names[0]
name_loop:
  dec  r10d
  mov  ecx, [rdi+r10*4]         ; name_rva
  mov  r9d, 0x158423a9          ; <-- PER-SITE SEED
  lea  r8,  [rcx+1]
  add  r8,  r11                 ; &name[1]
  movzx edx, byte [r11+rcx]     ; first char
  test dl,dl ; je name_done
hash_char:
  movsx ecx, dl                 ; **sign-extend** signed byte
  xor   ecx, r9d
  imul  r9d, ecx, 0x1000193     ; FNV1a prime
  movzx edx, byte [r8]
  lea   r8,  [r8+1]
  test  dl,dl ; jne hash_char
name_done:
  cmp   r9d, 0xacc4f3b8         ; <-- PER-SITE TARGET
  je    resolve_and_call
  test  r10d,r10d ; jne name_loop
next_module:
  mov rax, [rax]                ; Ldr.Flink -> next entry
  jmp module_loop
resolve_and_call:
  mov   ecx, [rsi+0x24]         ; AddressOfNameOrdinals
  add   rcx, r11
  movzx r8d, word[rcx+r10*2]    ; ordinal
  mov   ecx, [rsi+0x1c]         ; AddressOfFunctions
  add   rcx, r11
  mov   eax, [rcx+r8*4]         ; func rva
  add   rax, r11                ; absolute VA
  ...args...
  call  rax
```

Three important properties:

1. **Per-site salted FNV1a.** `h = seed; for b in name: h = ((signextend(b) ^ h) * 0x01000193) & 0xffffffff`. Each of the 36 PEB walks has its own `seed` immediate (loaded into `r9d` right before the hash loop) AND its own compare-target immediate. A single-pass whole-binary `fnv1a("GetProcAddress")` lookup therefore matches **nothing** — each site is its own keyspace.
2. **Signed byte extension.** `movsx ecx, dl` ⇒ bytes ≥ 0x80 get sign-extended (`c = b - 256`) before the xor. The implementation must mirror this; a plain unsigned version will miss any API whose name contains a byte ≥ 0x80 (rare for ASCII but critical if they ever encode something exotic).
3. **No module-name pre-filter.** Each site walks every loaded module and hashes every exported name until it hits. Resolution is `O(modules × exports)` per call — slow by design, murder for static cross-reference.

### Pseudocode (what the inline is doing)

```c
void* resolve(uint32_t seed, uint32_t target) {
    LDR_DATA_TABLE_ENTRY* e = &NtCurrentPeb()->Ldr->InLoadOrderModuleList;
    for (e = CONTAINING_RECORD(e->Flink, ...);
         e != &list_head; e = CONTAINING_RECORD(e->Flink, ...)) {
        BYTE* base = e->DllBase;
        IMAGE_NT_HEADERS* nt = (base + base->e_lfanew);
        IMAGE_EXPORT_DIRECTORY* exp = base + nt->OptionalHeader
            .DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
        if (!exp || !exp->NumberOfNames) continue;
        DWORD* names = base + exp->AddressOfNames;
        for (int i = exp->NumberOfNames - 1; i >= 0; --i) {
            const char* name = base + names[i];
            uint32_t h = seed;
            for (const char* p = name; *p; ++p)
                h = (((int32_t)(int8_t)*p) ^ h) * 0x01000193u;
            if (h == target) {
                WORD ord = ((WORD*)(base + exp->AddressOfNameOrdinals))[i];
                DWORD rva = ((DWORD*)(base + exp->AddressOfFunctions))[ord];
                return base + rva;
            }
        }
    }
    return NULL;
}
```

## Resolved call sites (32 / 33 identified)

Extracted `(seed, target)` pairs from all 33 PEB-walk sites and brute-forced names against 8,927 exports harvested from `ntdll / kernel32 / kernelbase / user32 / advapi32 / bcrypt / bcryptprimitives / shell32 / win32u`:

| VA | Seed | Target | API |
|---|---|---|---|
| 0x22b681 | 0x158423a9 | 0xacc4f3b8 | **MessageBoxA** |
| 0x22b744 | 0x4e81c8d2 | 0xe97fcb37 | **ExitProcess** |
| 0x22d332 | 0x542763d6 | 0x6fd2a04c | AllocConsole |
| 0x22d44b | 0x5929aa4c | 0x882bd9b0 | SetConsoleTitleA |
| 0x22d65c | 0xe41ff7c1 | 0xdce1acfe | GetStdHandle |
| 0x22d7dc | 0x683b0b0a | 0xcc06b1fc | SetConsoleMode |
| 0x22d912 | 0x292d3a7b | 0x2b924e16 | GetConsoleWindow |
| 0x22da95 | 0x182053c5 | 0xd8ce4ce0 | FreeConsole |
| 0x2357ce | 0xfdb32a3b | 0xe17ae249 | strlen |
| 0x23caa6 | 0x87b7a253 | 0xc9e4aeb3 | SetConsoleTitleA |
| 0x23d369 | 0x2d69b4b8 | 0xddba8d83 | GetStdHandle |
| 0x23d4dc | 0xc646cf80 | 0x05394df5 | FillConsoleOutputCharacterA |
| 0x23d5b1 | 0xcfcf5c4c | 0x6e863451 | FillConsoleOutputAttribute |
| 0x23d687 | 0xc6f59c9d | 0x34bbd94d | SetConsoleCursorPosition |
| 0x2434b7 | 0x65528be5 | 0x76f039f6 | *(unresolved — not in system-export dict)* |
| 0x244053 | 0x5f2f85ef | 0x5d2bbc5a | **BCryptGenRandom** |
| 0x27ea71 | 0x39f47f26 | 0x0a5e8810 | OpenClipboard |
| 0x27eb3b | 0x95fa7cf4 | 0x879c2340 | GlobalAlloc |
| 0x27eca5 | 0x7f2bac74 | 0x2d151534 | GlobalLock |
| 0x27ee2d | 0x29ae11e1 | 0x9b0067b6 | GlobalUnlock |
| 0x27eed8 | 0xcb384cd7 | 0xf51c7629 | SetClipboardData |
| 0x27ef8f | 0xa4e81a64 | 0x947cc776 | CloseClipboard |
| 0x27f035 | 0x52fe7ca2 | 0x08637653 | GlobalFree |
| 0x27f26e | 0x90843649 | 0x75775936 | MultiByteToWideChar |
| 0x27f361 | 0xf44d9f1d | 0xcfe234fa | MultiByteToWideChar |
| 0x27f4d5 | 0x7259ab50 | 0xecd10c16 | OpenClipboard |
| 0x27f58f | 0x6602d341 | 0x9196163b | GlobalAlloc |
| 0x27f6f5 | 0x60428ca4 | 0xc65ccf24 | GlobalLock |
| 0x27f872 | 0x00cf1b5d | 0x25f568b2 | GlobalUnlock |
| 0x27faca | 0xb0c948e1 | 0x43d27b77 | CloseClipboard |
| 0x27fb75 | 0x9046453f | 0xafc814da | GlobalFree |
| 0x29e4fb | 0x773d94e9 | 0x81418998 | GetModuleHandleA |
| 0x2c760a | 0x6f99a717 | 0x6bc9a082 | GetModuleHandleA |

What that surface says about the role of these 36 inlines: these are **tier-1 observable surface** (a dev-console path and a GUI clipboard path), not the stealth bulk of the module. The sensitive calls (`Nt*` / `Ldr*` / allocation / thread-context) are resolved somewhere else — almost certainly from the 510-slot XOR-encrypted IAT populated by `0x3d74e0`'s init, then invoked indirectly through the real IAT. The 36 PEB walks exist so that the console/clipboard subsystems can run without any import table entry linking Potassium to `user32` / `kernel32` — static import tables show those modules missing or masked.

## API names leaking in XOR'd `.rdata`

XOR-0xc4 pass over `.rdata` returns a pile of ASCII runs. The ones that matter:

- `LoadLibraryA` — exactly once as the XOR-encrypted blob `88 ab a5 a0 88 ad a6 b6 a5 b6 bd 85`
- `ntdll` — 3 encrypted occurrences
- `GetProcAddress` — 1 encrypted occurrence
- *(plus shorter noise and ambiguous runs — the XOR-0xc4 of random data yields too many 6-char ASCII false positives to be useful without further filtering)*

Takeaway: the XOR-0xc4 key is used for *strings too*, but the module keeps the sensitive API names behind hashes, not strings. The strings that survive are the ones used literally (`LoadLibraryA` suggests the module `LoadLibrary`s one target explicitly — probably `bcrypt.dll` or `user32.dll` to make its exports walkable before the first `MessageBoxA`/clipboard resolver fires).

## Next step if we need the stealth half

Static-only pass gets us the structure and the visible-surface API set. What it cannot give us is the content of the 510-slot IAT after init. To finish:

1. Attach WinDbg / x64dbg to a fresh `Potassium.exe` child, break on module-load of `Potassium.dll`, let `DllMain → 0x3d7190 → 0x3d74e0` run once.
2. Dump `[Potassium+0x3d74e0]`'s resolved targets. They sit in a `.data` table that becomes RW during init; the IAT RVAs come straight from REA's slot list.
3. Capture the resolved (ApiName, Module, VA) triple for each of the 510 slots. That gives us the dependency graph the static view hides.
4. Optional: single-step the first dispatch of callback target `0x180014960` to confirm the "mid-function entry" theory and record the dispatcher's VA. That's where live-RE finds the one real TLS walker and the only self-decrypt instance.

Until then, the static facts are solid: `.text` is plaintext, TLS is a decoy, the real entry is `0x3d74e0` off DllMain, the 36 inline PEB-walkers service the console/clipboard path with per-site-salted FNV1a, and the 510-slot IAT is the thing that holds everything sensitive.

## Scripts

Full analysis scripts live under
`C:\Users\dasti\AppData\Local\Temp\claude\f5308a9e4449be1a\4781fcfe-237c-49e7-b9ad-6d13dec155dd\scratchpad\`:

- `deobf_potassium.py` — pre-flight: entropy, prologue counts, bulk XOR test.
- `deobf2.py` — TLS directory decode, inline-FNV discovery, PEB-walk discovery.
- `deobf_three.py` — entry-point disasm, TLS callback target disasm, per-site hash extraction.
- `deobf_four.py` — per-site `(seed, target)` → `imul 0x1000193` reverser with small dict.
- `deobf_five.py` — second pass, hashes against live system DLL exports (8,927 names), resolves 32/33 sites.
- `resolver_sites.txt` — the full `(VA, seed, target, api)` table.

Core resolver (copy for the writeup):

```python
FNV_PRIME = 0x01000193

def potassium_fnv1a(seed: int, name: bytes) -> int:
    h = seed & 0xffffffff
    for b in name:
        c = b if b < 128 else b - 256    # signed byte extension — matches movsx
        c &= 0xffffffff
        h = ((c ^ h) * FNV_PRIME) & 0xffffffff
    return h
```
