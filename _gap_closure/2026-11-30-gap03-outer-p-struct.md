# GAP-03: outer P struct layout (installer callees)

Target: `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll`
SHA256 `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233` (verified this session via certutil), size 10548736 (verified).
Image base `0x180000000`, entry RVA `0x3d7190` (pefile, this session).

## Method and source status

- **REA (Ghidra 12.1.4), partial.** `open_binary` succeeded. `procedure_pseudo_code(FUN_180342380)` and `procedure_info(FUN_180342380)` returned, both with subject sha `e3a3...2233`. Evidence ids: `ev_9003550eefe710d20e47dcf5d17c8f32317b34db0c22a64ea3f67f66b1d6c8b5` (pseudo), `ev_ee70b34cfff1e878e81e5d497a7b9fd21b48bef31594d44bce35e635eef19ecc` (info).
- **REA failed for everything else.** `procedure_pseudo_code(FUN_18034bb50)` and `procedure_assembly(FUN_180342380)` both hit the 10 MiB MCP response budget. A later assembly retry hit a 900000 ms Ghidra startup deadline. Its diagnostics show Ghidra importing `RobloxPlayerBeta.exe` (sha `dfdae080...`), not Potassium.dll. `procedure_callers`, `list_documents` and `current_document` failed or were unavailable. Session state is not trusted after that point. `close_binary` is at the end of this doc.
- **Fallback used for all byte claims below.** pefile reads the PE. Raw bytes are disassembled with capstone 5.0.7 x86-64 (`scratchpad\gap03\disasm_p.py`, output `fun_180342380.txt`, `fun_18034bb50_full.txt`). File offsets come from `pe.get_offset_from_rva`. Function ends were taken from the `ret` instructions at `0x180342572` and `0x18034c50d`.
- **Caller xrefs: none found.** A `call`/`jmp rel32` scan of all executable sections finds 0 hits for either VA. An absolute 8-byte pointer scan of every section finds 0 hits. The installers may be reached through computed addresses or a table not yet recovered. Caller side is **not verified**.

Registers: rcx = P (first param, both installers). `FUN_180342380` also takes rdx = `bool* out` (written at `0x180342548`: `mov byte [r14], cl`). That is a separate argument, not a P field.

## Field table (confirmed reads and writes in the two installers)

Every row cites the exact VA of the access. `P` is the first parameter. Where a field is read through a register that was loaded from P, the load is cited.

```c
struct P {
    /* +0x000..+0x017 */ unknown;  // no read or write in either installer (not verified beyond these two)
    /* +0x018 */ GlobalState* gS;  // FUN_180342380 @0x1803423a7 mov rdi,[rcx+0x18]; FUN_18034bb50 @0x18034bb79 mov r15,[rcx+0x18]
    /* +0x108 */ uint64 cnt_108;   // FUN_18034bb50: @0x18034be17 mov [rsi+0x108],rax (zero); @0x18034be8? add [rsi+0x108] @0x18034c02b, @0x18034c087; read @0x18034c216, @0x18034c322
    /* +0x190 */ Struct190* p190;  // FUN_18034bb50 @0x18034bb83 mov r12,[rcx+0x190]; reloaded @0x18034bd22, @0x18034c0ef, @0x18034c220, @0x18034c301, @0x18034c3ee, @0x18034c495
    /* +0x1401 */ uint8 flag_1401; // FUN_18034bb50 read @0x18034bb9a cmp byte [rcx+0x1401],r8b; @0x18034be1e; @0x18034c123
    /* +0x1420 */ int64 ts_1420;   // FUN_18034bb50 write @0x18034bec8 mov [rsi+0x1420],rdx (computed value)
    ...
};
// size >= 0x1428 (highest accessed field +0x1420 qword)
```

Full field table with type and per-access evidence:

| Off | Type (confirmed) | Access | VA | Insn | Notes |
|---|---|---|---|---|---|
| +0x18 | `GlobalState*` | R | 0x1803423a7 (FUN_180342380) | `mov rdi, [rcx+0x18]` | gS. Also re-read as `mov rbx,[rsi+0x18]` at 0x18034249d and 0x180342528 |
| +0x18 | `GlobalState*` | R | 0x18034bb79 (FUN_18034bb50) | `mov r15, [rcx+0x18]` | gS |
| +0x108 | `uint64` | W | 0x18034be17 (FUN_18034bb50) | `mov [rsi+0x108], rax` (rax=0) | zeroed in the cb path |
| +0x108 | `uint64` | RMW | 0x18034c02b | `add qword [rsi+0x108], r14` | accumulator (r14 = length from a prior call) |
| +0x108 | `uint64` | RMW | 0x18034c02b, 0x18034c087 | `add [rsi+0x108], r14` (0x18034c02b) / `add [rsi+0x108], rcx` (0x18034c087) | accumulator |
| +0x108 | `uint64` | R | 0x18034c216, 0x18034c322 | `mov rdx,[rsi+0x108]`, `mov r8,[rsi+0x108]` | |
| +0x190 | `Struct190*` | R | 0x18034bb83 | `mov r12, [rcx+0x190]` | loaded; used as struct base (see Struct190) |
| +0x1401 | `uint8` | R | 0x18034bb9a, 0x18034be1e, 0x18034c123 | `cmp byte [rcx/rsi+0x1401], ...` | boolean flag; zero/nonzero tested |
| +0x11f0 | `int64` | R | 0x18034bba3 | `cmp qword [rcx+0x11f0], r8` | signed compare vs 0, `jge` |
| +0x11f0 | `int64` | R | 0x18034be26 | `mov rdx, [rsi+0x11f0]` | copied to +0xc8 @0x18034be30 |
| +0x0a0e | `uint8` | R | 0x18034be90 | `cmp byte [rsi+0xa0e], 0` | flag |
| +0xc8 | `int64` | W | 0x18034be30, 0x18034be60 | `mov [rsi+0xc8], rdx` | written from +0x11f0 or `[rdi+0x5c]` |
| +0xc8 | `int64` | R | 0x18034c0a0, 0x18034c2fa-0x18034c308 | `mov rax,[rsi+0xc8]`, `mov rbx,[rsi+0xc8]` | |
| +0xd8 | `int64` | RW | 0x18034c07d (R), 0x18034c094 (W), 0x18034c0aa (R) | `mov rdx,[rsi+0xd8]` / `mov [rsi+0xd8],rdx` / `cmp [rsi+0xd8],rax` | cursor |
| +0xd8 | `int64` | R | 0x18034c30f | `sub rbx, [rsi+0xd8]` | |
| +0x1420 | `int64` | W | 0x18034bec8 | `mov [rsi+0x1420], rdx` | value computed from `[rdi+0x48]` via magic-divide, not a P-derived field |

Struct190 (pointed to by P+0x190, dereferenced in FUN_18034bb50):

| Off | Access | VA | Notes |
|---|---|---|---|
| S+0x00 `uint32 state` | R | 0x18034bbe1 `cmp dword [r12], r8d` | state gate, `jne` @0x18034bbe5 |
| S+0x00 `uint32 state` | W | 0x18034bd29 `mov dword [rax], 1` (rax=[P+0x190]) | set to 1 on success path |
| S+0x08 `char* name` | R | 0x18034c0f6 `mov rcx, [rax+8]` (rax=[P+0x190]) | string walked with `cmp byte [rcx+r13+1], 0`, length limit 0x400 @0x18034c110 |
| S+0x10 `uint16` | W | 0x18034bdde `mov [r12+0x10], ax` | |
| S+0x12 `uint16` | W | 0x18034be0f `mov [r12+0x12], ax` | |
| S+0x12 `uint16` | R | 0x18034c34e `movzx eax, word [rcx+0x12]` (rcx=[P+0x190]) | |
| S+0x14 `uint32` | R/W | 0x18034bd85 (W 0x4e), 0x18034bd97 (W 9), 0x18034bdb0 (R), 0x18034be6c (W 8), 0x18034c3d7 (W 0x19), 0x18034c04e (W 0x38) | status/error code slot |

Struct190 is a struct base taken straight from P+0x190 and written through. Its size is not verified beyond S+0x14 dword (last offset accessed).

FUN_180342380 accesses (P-relative, complete):

| Off | Access | VA | Notes |
|---|---|---|---|
| +0x18 | R | 0x1803423a7, 0x18034249d, 0x180342528 | gS (see above) |
| +0x1240 | R | 0x180342496 `mov rcx, [rsi+0x1240]` (rsi=P) | `char*` config string. Byte at `[ptr+1]` is tested (`inc rcx; cmp byte [rcx],0` @0x1803424a1..0x1803424a4) and the empty case falls back to a default `DAT_1803fe190` @0x1803424ca. This is the only read of a P-field from a string pointer in FUN_180342380. |

FUN_180342380 P-field reads are only +0x18 and +0x1240. It does not touch +0x190.

## Callees that receive P as a whole (not enumerated)

Per the instruction, callee reads are out of scope. These calls pass P, so callees may read more P fields:

- FUN_180342380: `call 0x180361ba0` (0x1803423f9, rdx=P), `call 0x180319360` (0x180342516, rcx=P), `call 0x1803610b0` (0x180342539, rcx=P).
- FUN_18034bb50: `call 0x18034c640` (0x18034bd37, rcx=P), `call 0x18032fba0` (0x18034be8b, rcx=P), `call 0x18032fbe0` (0x18034be37, rcx=P), `call 0x18032fbd0` (0x18034c09b, rcx=P).

## Size

Highest P-relative access in either installer is the qword store at `+0x1420` (VA 0x18034bec8), so **size >= 0x1428**. This is a lower bound from installer accesses only. Callee reads (including the P-passing calls above) may extend it. Caller allocation size is not verified.

## Caller side (not verified)

- Direct `call` or `jmp` to 0x180342380: 0 hits (section scan).
- Direct `call` or `jmp` to 0x18034bb50: 0 hits.
- Absolute 8-byte pointer to either VA in any section: 0 hits.
- REA `procedure_callers` returned "No app is open" on every attempt after the session dropped. Not retried successfully.

Callers may use indirect dispatch (vtable, cb-slot stores as seen in FUN_180342380, which stores FUN_180343ae0 and FUN_180342b80 into gS+0x6F8 and gS+0x700) or may be reached through a data-computed address. That is not determined here.

## Initialization claims (not verified)

FUN_18034bb50 reads P+0x108, P+0xc8, P+0xd8, P+0x1401, P+0x11f0, P+0xa0e and P+0x190 as inputs. The caller has to initialize them to whatever the installer's logic expects. The installer writes some of them and reads others before writing (e.g. P+0x108 read at 0x18034c216 after a write path), so the required init state is **not established** by these two procedures alone. Zero-init of the whole P struct before the call is plausible but **not verified** (no caller found).

## Gaps and next steps

1. Re-open `Potassium.dll` in REA in a fresh session. Then retry `procedure_assembly` and `procedure_callers` for both installers. The 10 MiB response budget needs `REA_MCP_MAX_RESPONSE_BYTES` raised at REA startup, which the tool says needs a restart.
2. Find callers: scan for `lea reg, [rip+X]` where X resolves to 0x180342380 or 0x18034bb50 (rip-relative address materialization, not caught by the `call rel32` or absolute scan). Also check the cb-slot install code near gS+0x6F8/+0x700.
3. Dump the callee bodies for `0x180361ba0`, `0x180319360`, `0x1803610b0`, `0x18034c640`, `0x18032fba0`, `0x18032fbe0`, `0x18032fbd0` to extend the P field list.
4. Map `0x180324980` (called with `[P+0x1240]`-derived string and `gS+0x740`) for the config-string contract.

## REA close

`close_binary` attempted at the end of this session.
