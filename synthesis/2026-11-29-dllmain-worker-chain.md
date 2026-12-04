---
date: 2026-11-29
kind: binary-forensic
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
rea-provider: ghidra-12.1.4
scope: entry → _CRT_INIT → user DllMain → worker thread → first Enigma-decrypted string
dmca: 17 USC § 1201(f)
---

# DllMain → worker → VM-interpreter chain

Deep walk of the control flow from PE entrypoint until the first obfuscated string gets decrypted on the worker thread. This is the "first 10 microseconds of Potassium's runtime life" after Potassium's own manual-mapper hands control over.

## 0. Call chain summary

```
entry (0x1803D7190)                      — MSVC __scrt_dllmain_crt_thunk
  ├─ FUN_1803D74E0 (if DLL_PROCESS_ATTACH) — _CRT_INIT
  └─ FUN_1803D7050 (__scrt_common_main_seh)
       ├─ FUN_1803D81F0 (XOR'd IAT slot)  — exit-handler registration callee
       ├─ FUN_1803D6E40                   — CRT static-init array walker
       ├─ FUN_1801F57A0 **← REAL DllMain**
       │    ├─ IAT[atexit](1, &LAB_1801F5750)
       │    ├─ std::string path "LOCALAPPDATA"
       │    ├─ IAT[getenv]("LOCALAPPDATA")
       │    ├─ path = %LOCALAPPDATA% / "Potassium" / "workspace"
       │    ├─ fs::create_directory(path)
       │    ├─ path = %LOCALAPPDATA% / "Potassium" / "autoexec"
       │    ├─ fs::create_directory(path)
       │    ├─ store path in global DAT_1804DF9A0 (std::string)
       │    ├─ FUN_1803D6440(1)              — create event handle
       │    ├─ IAT[_beginthreadex](0, 0, FUN_1801F6960, event)
       │    └─ IAT[CloseHandle](thread_handle)
       └─ FUN_1803D6FB0                   — CRT exit list-walker post-dllmain

             ... DllMain returns 1 to the loader ...

worker thread (FUN_1801F6960)
  └─ FUN_18022BEE0(DAT_1804F8EE8)        — **Enigma-style string decryptor**
       ├─ IAT[0x4D83_whatever](0x202, local_1f8)  — IAT call, maybe seed init
       ├─ FUN_1803D6440(0x730)           — allocate 1840 bytes
       ├─ FUN_1803D76C4(mem, 0, 0x730)   — memset 0
       ├─ FUN_180121E30(mem)             — ctor on allocation; returns opaque
       ├─ writes decryption state onto local_298..local_288 (34-byte seed):
       │    0xa2aaecef 0xf2ede9a3 0xeaf0edfd 0xdfde99e7 0x23dcd3d4 ...
       ├─ **VM-interpreter string-decrypt loop** (0x18022BFAA ↔ 0x18022CBAE)
       │    — reads DAT_1804F10E0 / DAT_1804F10E8 state globals
       │    — mutator: byte_out = f(byte_in, idx_lo, state_hi, state_lo)
       │        branches cover > 400 distinct opcodes/offsets
       │        each updates local_2a8 output byte + indexes
       │    — on exit: calls FUN_180094C60 with the decoded buffer
       │    — reads lVar7+0x538 as a mutex, calls EnterCriticalSection via IAT
       │    — compares *(lVar7+0x584) against 0x7FFFFFFF (likely refcount)
       │    — eventually registers FUN_18022A890 as a callback at *plVar4 + 0x588
       └─ IAT[_endthreadex]()
```

## 1. User DllMain body (FUN_1801F57A0) — stack string analysis

Byte-cited stack-local ASCII QWORDs (little-endian) — these are the ONLY plaintext strings in the whole DllMain, assembled on-stack byte-by-byte because they must evade YARA's ASCII scan:

| Stack offset | QWORD | ASCII (LE) |
|---|---|---|
| local_f8 | `0x7569737361746f50` | `Potassiu` |
| uStack_f0 | `0x6d` | `m\0` |
| local_e8 | `0x5050414c41434f4c` | `LOCALAPP` |
| uStack_e0 | `0x41544144` | `DATA\0` |
| local_138 | `0x636170736b726f77` | `workspac` |
| uStack_130 | `0x65` | `e\0` |
| local_138 | `0x636578656f747561` | `autoexec` |
| uStack_130 | `0x00` | `\0` |

**No plaintext string in `.rdata`.** Every string lives on the stack, built from immediate QWORD stores. This matches Potassium's anti-strings posture.

The sentinel pattern `0x54384a85cf0d44c5` appears at `local_128`/`local_138` — likely a canary / allocation tag. The `0xf68f106c8c7ee13a` at `local_148` / `uStack_130` is another sentinel (same both slots, so it's a constant).

## 2. Resolved IAT thunks referenced in DllMain

Ghidra reads IAT slots raw (XOR-C4 encrypted on disk) so it prints them as bogus function pointers. Each `(*(code *)0xc4c4c4c4c4XXYYZZ)()` call is actually `CALL [IAT slot @ RVA (0xc4^XX)(0xc4^YY)(0xc4^ZZ)...]`.

| Raw pseudo-value | XOR-C4 decoded RVA | Target / purpose |
|---|---|---|
| `0xc4c4c4c4c489680c` | `0x004DACC8` | atexit-family (`_crt_atexit` or `_register_onexit_function`) |
| `0xc4c4c4c4c4890f50` | `0x004DCB94` | `getenv("LOCALAPPDATA")` — IAT slot for `api-ms-win-crt-environment-l1-1-0.getenv` |
| `0xc4c4c4c4c4890ee2` | `0x004DCA26` | `_beginthreadex` — IAT slot for `api-ms-win-crt-runtime-l1-1-0._beginthreadex` |
| `0xc4c4c4c4c4897c8c` | `0x004DB848` | `CloseHandle` — IAT slot in KERNEL32 FT range |
| `0xc4c4c4c4c489733c` | `0x004DB7F8` | KERNEL32 FT range — `GetLastError`/`SetLastError`/`_errno`-family |

Deriving offset-to-DLL via section-mapped FT bases (from pe-structure doc §6.4):
- 0x4DACC8 is in `.rdata` (past import descriptors at 0x4D982C+0x21C = 0x4D9A48, before IAT at 0x3EB000) — likely a FirstThunk-adjacent thunk table entry
- 0x4DCB94 and 0x4DCA26 are past import descriptors, in the `.rdata` IAT thunk region
- 0x4DB848 is also in that range

The crypto here is deterministic: Ghidra literally reads 8 bytes from the IAT location, treats them as a QWORD, and prints as a pointer. The on-disk bytes are `XX ^ 0xC4` for each byte of the actual IAT slot address. No dynamic hash resolution — just straightforward XOR-C4 of the RVAs in the IAT.

## 3. Worker thread entry (FUN_1801F6960)

Just 5 instructions of code, 3 statements of C:

```c
undefined8 FUN_1801F6960(longlong event_handle) {
  FUN_18022BEE0(DAT_1804F8EE8);          // (1) call real runtime with ctx global
  IAT[0x4DB864]();                         // (2) _endthreadex
  if (event_handle != 0)
    thunk_FUN_1803D76FA(event_handle, 1); // (3) signal/close event
  return 0;
}
```

- `DAT_1804F8EE8` — global in `.data` section (RVA 0x4F8EE8). At file offset 0x4F7698 (= 0x4DCA00 + 0x4F8EE8 - 0x4DE000). Read raw: likely 0 at rest, populated by manual-mapper or TLS CB before worker runs.
- `IAT[0x4DB864]` — likely `_endthreadex` (CRT-runtime range).
- `thunk_FUN_1803D76FA` — one-liner wrapper, usage pattern suggests `operator delete` or SetEvent + CloseHandle.

## 4. FUN_18022BEE0 — the "Enigma string decryptor"

### 4.1 What it is

**NOT a Luau bytecode interpreter.** It is a **byte-level transformation VM** that decrypts the stack-local 34-byte seed (local_298..local_284) into an output buffer using arithmetic/XOR state transitions driven by two global state values `DAT_1804F10E0` (uVar14) and `DAT_1804F10E8` (uVar8).

The seed bytes (stored as DWORD immediates to avoid IAT/crc-scan triggers):
```
0xa2aaecef  0xf2ede9a3  0xeaf0edfd  0xdfde99e7  0x23dcd3d4  0 0 0 0
```

= raw bytes: `ef ec aa a2 a3 e9 ed f2 fd ed f0 ea e7 99 de df d4 d3 dc 23 ...`

The VM reads these bytes into `bVar1`, applies transformations like:
```
local_2a8 = cVar3 + 0x19U + bVar1 + (bVar1 & cVar3 + 0x19U) * -2 + 0x51;
```
— which is `A + B - 2*(A & B) + C = (A XOR B) + C` (bit trick for XOR using AND + mul-2 + add).

Each branch picks a DIFFERENT constant pair (C_add + C_shift) based on `uVar8 - uVar14` delta. With **400+ distinct branches** in the loop, this is an interpreted state-machine, not plain XOR.

### 4.2 Why the VM

Potassium wants to:
1. Hide the plaintext of critical strings (API hash constants, paths, IPC pipe names, autoexec script filenames) from YARA strings scan on disk
2. Hide them from Ghidra static analysis (constant propagation can't simulate 400-branch state machines reliably)
3. Hide them from runtime memory snapshots taken BEFORE the first decrypt (globals `DAT_1804F10E0/F10E8` are 0 at rest; populated only during DllMain → worker handoff)

Classic Enigma-style string obfuscation. This is why the plan called Potassium's body "Enigma-packed" — the body IS the Enigma unpacker, applied one string at a time inline wherever a sensitive string would otherwise appear.

### 4.3 Decoded output (what the first string IS)

Not resolved statically — the state transitions depend on uVar8/uVar14 which are set at runtime by DAT_1804F10E0/F10E8. These globals live in `.data` section at RVA 0x4F10E0/0x4F10E8. At file offset = 0x4DCA00 + (0x4F10E0 - 0x4DE000) = 0x4EFCE0 / 0x4EFCE8.

Reading those file bytes at rest gives the on-disk XOR'd state (or 0, since .data is usually zero-initialized at rest). To actually resolve the decrypted string, one needs to:
1. Instrument the DLL with Frida/dynamic trace at runtime, OR
2. Emulate FUN_18022BEE0 in a sandbox with `DAT_1804F10E0 = X, DAT_1804F10E8 = Y` as variables and symbolic execute

### 4.4 Post-decrypt usage

After the decrypt loop, the code:
1. Calls `FUN_180094C60(&local_268, decoded_buffer, strlen)` — constructs std::string from decoded bytes
2. Takes a mutex at `lVar7 + 0x538` (lVar7 = FUN_180121E30 return value = ctor result on 1840-byte alloc)
3. Compares `*(lVar7 + 0x584) == 0x7FFFFFFF` — std::shared_ptr refcount singular check
4. Stores decoded string at `lVar7 + 0x450` (std::string field in a struct)
5. Registers `FUN_18022A890` as a callback at `*DAT_1804F8EE8 + 0x588`
6. Calls `FUN_180123480(*DAT_1804F8EE8)` — some register/subscribe operation

So FUN_18022BEE0 is setting up ONE subsystem: decodes its name, allocates its context, takes its mutex, publishes it into the global runtime manifest at offset 0x588. This whole function is called ONCE per subsystem — there are many more FUN_1802BEE0-style setup functions for each.

## 5. Global runtime state slots (discovered in DllMain + worker)

| Global | VA | RVA | Role (inferred from code) |
|---|---|---|---|
| `DAT_1804DECC0` | 0x1804DECC0 | 0x4DECC0 | `/GS` SecurityCookie |
| `DAT_1804EF718` | 0x1804EF718 | 0x4EF718 | stores `*lpvReserved` from DllMain (image base?) |
| `DAT_1804EF788` | 0x1804EF788 | 0x4EF788 | stores hModule from DllMain |
| `DAT_1804DF9A0` | 0x1804DF9A0 | 0x4DF9A0 | `std::string` holding autoexec dir path |
| `DAT_1804DF9B8` | 0x1804DF9B8 | 0x4DF9B8 | string length / capacity |
| `DAT_1804DF9C0` | 0x1804DF9C0 | 0x4DF9C0 | `std::string` holding workspace dir path (?) |
| `DAT_1804DF9D8` | 0x1804DF9D8 | 0x4DF9D8 | string length / capacity |
| `DAT_1804F10E0` | 0x1804F10E0 | 0x4F10E0 | Enigma state low (uVar14) |
| `DAT_1804F10E8` | 0x1804F10E8 | 0x4F10E8 | Enigma state high (uVar8) |
| `DAT_1804F8EE8` | 0x1804F8EE8 | 0x4F8EE8 | **global runtime context pointer** (passed to every subsystem init) |
| `DAT_180485B28` | 0x180485B28 | 0x485B28 | vtable for ctor used inside subsystem registration |

Adjacent fields on the subsystem struct (lVar7 = FUN_180121E30 result):
- `lVar7 + 0x450` — std::string (subsystem's decoded name)
- `lVar7 + 0x538` — CRITICAL_SECTION
- `lVar7 + 0x584` — refcount (compared against INT_MAX)
- `lVar7 + 0x588` — callback slot (`FUN_18022A890` registered here)
- `lVar7 + 0x730` — end of 1840-byte alloc

## 6. Byte-cite table

| Fact | REA Evidence ID |
|---|---|
| entry 0x1803D7190 pseudo + 61-byte body | `ev_46fd1d868857701ef278f2d70f082bc1ac5e2a5085238e0b9858a65101542b32` |
| FUN_1803D7050 pseudo (CRT wrapper) | `ev_a2a297e4e1aac3ec37aa3126a646293c34c95d5e9825c9cc7f78d48baa1df976` |
| FUN_1801F57A0 pseudo (real DllMain) | `ev_2691ac3444e2a45a3eee20a74f9ecbe2b6fc5acc3328f8a3db45e72970646ed5` |
| FUN_1801F6960 pseudo (worker entry) | `ev_57e11092b3f58a9be3883d7a06c30a4750e15e10a1aa09136993d732654a1494` |
| FUN_18022BEE0 pseudo (Enigma decryptor) | `ev_e6f3925d1450b640a5fc2fa6ca6594bd95fca281ed37321d2eed154023963931` |

## 7. CorvusExec copy implications

This chain gives us the architectural template for CorvusExec:

1. **DllMain shell** — MSVC `__scrt_dllmain_crt_thunk` + `__scrt_common_main_seh`, standard CRT. No custom.
2. **User DllMain** must:
   - Build `%LOCALAPPDATA%\CorvusExec\workspace` + `%LOCALAPPDATA%\CorvusExec\autoexec`
   - Call `_beginthreadex(0, 0, worker, event)` where worker is our runtime entry
   - Return 1 (success) with no further work on LoaderLock thread
3. **Worker thread** must:
   - Take global context pointer (equivalent to DAT_1804F8EE8)
   - For each subsystem: allocate struct, take mutex, decode name (optional Enigma), register callback
   - Install cb.preresume / cb.userthread via P→gS chain (plan §4 Phase D)
4. **String obfuscation** — NICE-TO-HAVE, not required for YARA invisibility. XOR-C4 of IMPORT/TLS/LoadCfg/Debug is the primary defense. Stack-local ASCII strings (like Potassium's "Potassium", "LOCALAPPDATA", etc.) are secondary. The Enigma-style byte decryptor for ONE string per subsystem is tertiary. Skip Enigma for v1.

See `2026-11-29-pe-structure-complete.md` §10 for the three posture-clone options (A/B/C) and recommendation (A or C — skip the XOR obfuscator).
