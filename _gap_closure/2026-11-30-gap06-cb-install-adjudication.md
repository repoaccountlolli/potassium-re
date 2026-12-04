# gap06: cb-install site adjudication (Luau vs libcurl)

Date: 2026-11-30
Target: `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll`
SHA256: `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233` (verified via certutil and REA open_binary, 10,548,736 bytes)
Tools: REA (Ghidra 12.1.4 provider) for procedure resolution, assembly, pseudocode, read_bytes; python + capstone 5.0.7 for disassembly of raw bytes and XOR-0xC4 string decoding.

## Verdict (one line)

**All three VAs are libcurl-side.** Two sit in libcurl SMTP / SMB protocol code; the third is in the same struct family. No VA is shown to write a Luau global_State. The prior F141/F142 "Luau triangle" reading is refuted by the enclosing-function strings.

## Evidence chain

### 1. Enclosing procedures

| VA | Enclosing proc (REA) | Body ranges | Notes |
|---|---|---|---|
| `0x1803423D0` | `FUN_180342380` (`0x180342380`-`0x180342572`, 499 B) | contiguous | Entry; `procedure_callers` = `[]` (complete). Indirect dispatch only. |
| `0x18034C2DF` | none (`resolve_containing_procedure` → `not_in_procedure`) | n/a | Lies in the gap `0x18034c215`-`0x18034c3d7` of FUN_18034bb50's body. Control flow attaches it (see §3). |
| `0x18034C2E6` | none (same gap) | n/a | Same block as above. |
| `0x18034C3D7` (F253 site) | `FUN_18034bb50` (body range `0x18034c3d7`-`0x18034c4e4`) | non-contiguous, 3 ranges | `procedure_callers` = `[]` (complete). |

Entry-point dispatch: neither FUN_180342380 nor FUN_18034bb50 has a resolved direct caller. Both are reached through indirect calls (function-pointer tables), so the "installer" callers named in the brief (FUN_180342380 / FUN_18034bb50 as Luau installers) are not a Luau-installer chain. They are not callable from anything Ghidra can resolve.

### 2. Base-register provenance, per VA

**0x1803423D0 (preresume-slot write)** — assembly, REA `procedure_assembly` on `0x180342380`:
```
0x180342380: MOV qword ptr [RSP + 0x18], RBX ...
0x1803423a7: MOV RDI, qword ptr [RCX + 0x18]     ; RDI = param_1->+0x18
0x1803423b1: MOV RSI, RCX                        ; RSI = param_1 (entry first arg)
0x1803423be: LEA RAX, [0x180343ae0]              ; candidate fn ptr
0x1803423c5: MOV qword ptr [RDI + 0x6a0], 0x1d4c0
0x1803423d0: MOV qword ptr [RDI + 0x6f8], RAX    ; <- the VA
0x1803423ef: MOV qword ptr [RDI + 0x700], RAX    ; (LEA 0x180342b80 earlier at 0x1803423de)
```
Base = `*(param_1 + 0x18)`. RCX is not reassigned between 0x1803423a7 and 0x1803423d0 (RCX is set to RDI only at 0x1803423b6 for a call argument; RDI is callee-saved under Win64, so it survives the CALL at 0x1803423b9).

**0x18034C2DF and 0x18034C2E6 (userthread-slot write and interrupt clear)** — raw bytes via REA `read_bytes 0x18034C280 len 192`, disassembled with capstone:
```
0x18034C2B0: MOV RCX, RSI
0x18034C2B3: MOV RDI, qword ptr [RSI + 0x18]     ; RDI = param_1->+0x18
0x18034C2BC: MOV RDX, qword ptr [RDI + 0x6a0]
0x18034C2C3: CALL 0x1803255a0                    ; out-param = [rsp+0x40]
0x18034C2CC: CMP qword ptr [RSP + 0x40], RBX
0x18034C2D1: JE 0x18034c2e6
0x18034C2D3: MOV qword ptr [RDI + 0x6b0], RBX
0x18034C2DA: MOV RAX, qword ptr [RSP + 0x40]
0x18034C2DF: MOV qword ptr [RDI + 0x6b8], RAX    ; <- VA 1 (userthread-slot write, value = out-param)
0x18034C2E6: MOV qword ptr [RDI + 0x6a8], 0      ; <- VA 2 (interrupt-slot CLEAR, not a fn-ptr install)
0x18034C2F5: JMP 0x18034bdb8                     ; re-enters FUN_18034bb50 body
```
Base = `*(RSI + 0x18)`, RSI = param_1 (`MOV RSI,RCX` at 0x18034bb80 in FUN_18034bb50's prologue, byte-cited in the assembly listing). The block exits by JMP into FUN_18034bb50's body (0x18034bdb8), so it is a tail chunk of that function, not a separate procedure. The entry into the block (what jumps to 0x18034C280) is not byte-cited here.

Correction to the brief: `0x18034C2E6` is `MOV qword [RDI+0x6a8], 0`. It writes the constant 0, not a function pointer. Only `0x18034C2DF` writes a pointer-shaped value, and that value is a memory read, not a code address.

**0x18034C3D7 (F253 `mov dword [r12+0x14], 0x19`)** — bytes from `read_bytes 0x18034C3A0`, aligned by the decode landing on 0x18034C3E0:
```
0x18034C3D7: MOV dword ptr [R12 + 0x14], 0x19    ; errorcode write, R12 = state object
0x18034C3E3: MOV qword ptr [R15 + 0x6c0], 0
0x18034C3EE: MOV RAX, qword ptr [RSI + 0x190]
0x18034C3F7: MOV RBX, qword ptr [RSI + 0x18]     ; RBX = param_1->+0x18 (same base family)
0x18034C421: CALL 0x18034c5a0
0x18034C45D: CALL 0x1803255a0
0x18034C46E: MOV qword ptr [RBX + 0x6b0], 0x2d
0x18034C485: MOV qword ptr [RBX + 0x6a8], RDI
```
R12 provenance: `0x18034bb83: MOV R12, qword ptr [RCX + 0x190]` in FUN_18034bb50's prologue, so R12 = `param_1->+0x190`. R12 is zeroed only on one path (0x18034bde4, `XOR R12D,R12D`) that jumps to 0x18034c0ef, not to 0x18034c3d7.

The `0x19` store is the only write to `[R12+0x14]` in its range, and the `[R12]` state dword is switched on at 0x18034bd55 (jump table at `0x34c4e8`). Other `[R12+0x14]` stores in the same function: `0x4e`, `0x9`, `0x8`, `0x38`, plus `EAX` from a call return (0x18034c017). The CURLcode enum name for `0x19` is not verified in this binary, so I do not name it. The brief's claim that `0x19 = CURLE_FTP_WEIRD_SERVER_REPLY` is not byte-checked and is not carried forward here.

### 3. Enclosing-function identity (the decisive step)

Strings decoded from the binary by XOR-0xC4 (every string table here is encoded this way; the decode is a single-byte XOR, verified on the 80-byte blob at `0x180409850`):

- `0x1804079A8` (`read_bytes` 96 B): `SERVERGREET`, `EHLO`, `HELO`, `UPGRADETLS`, `COMMAND`, `MAIL`, `RCPT`, `DATA`, `POSTDATA`. This is the SMTP state-name table.
- `0x180407A18` (`read_bytes` 96 B): `state change from %s to %s`, `EHLO %s`, `HELO %s`, `SMTPUTF8`, `VRFY %s%s%s%s`, `EXPN`, `%s %s%s`. This is the SMTP state-change / command format set.
- `0x180409868` (within the 80-byte blob at `0x180409850`, offset ~0x18, computed not separately read): `SMB upload needs to know the size up front`. This is an SMB protocol error string.

FUN_180342380 uses the SMTP strings directly. At 0x180342501-0x180342516 it calls `FUN_180319360(param_1, DAT_180407a18, DAT_180407790[state*8], DAT_1804079a8)`, i.e. `(ctx, "state change from %s to %s", names[old], names[new])`. The state index is `[RBX+0x738]` (read at 0x1803424eb, written at 0x18034251b). So FUN_180342380 is an SMTP connection-state machine that logs its state transitions.

FUN_18034bb50 uses the SMB string at 0x180409868 in its error path (0x18034bbb3, `LEA RDX,[0x180409868]; CALL 0x180318f90`), guarded by `[RCX+0x1401]` and `[RCX+0x11f0]`.

Both functions take `param_1` as the protocol context and read `param_1->+0x18` as their working struct. That working struct is the same one in all three VAs.

### 4. Cross-check against Luau-side expectation

Luau-side predicates that would have to hold for "Luau global_State":
- a per-VM string/format table: not present in either function (format strings are SMTP and SMB)
- a Lua API call pattern (`lua_*`): no imports or call targets in the resolved bodies were named as Lua APIs; not checked exhaustively in this pass
- the state object reached through `param_1->+0x18` being `global_State`: not established by any byte read here

Libcurl-side predicates observed:
- SMTP state-name and command strings (byte-cited above)
- SMB error string (byte-cited above)
- errorcode-style writes `[R12+0x14] = small int` (0x4e, 0x9, 0x8, 0x38, 0x19) in a switch over `[R12]`

## Per-VA verdict

| VA | Verdict | Base register | Basis |
|---|---|---|---|
| `0x1803423D0` | **libcurl** (SMTP state machine, FUN_180342380) | `RDI = [param_1+0x18]`, `param_1 = RCX` on entry | SMTP strings; state-change log call at 0x180342516 passes `param_1` as the logging context |
| `0x18034C2DF` | **libcurl** (tail chunk of FUN_18034bb50, SMB/protocol handler) | `RDI = [RSI+0x18]`, `RSI = RCX` (0x18034bb80) | Tail chunk jumps into FUN_18034bb50 at 0x18034bdb8; SMB error string in same function |
| `0x18034C2E6` | **libcurl** (same block; this is a CLEAR, not an install) | same as above | `MOV qword [RDI+0x6a8], 0` |
| `0x18034C3D7` (F253) | **libcurl** (FUN_18034bb50 errorcode write) | `R12 = [param_1+0x190]`; `RBX/R15 = [param_1+0x18]` | `[R12+0x14]` errorcode write in the switch-driven state function |

## Overall

**All-libcurl** for all four write sites. Mixed is not supported: no VA resolves to a Luau global_State by any byte read in this pass.

The one residual doubt is the base object type. Byte evidence shows `param_1->+0x18` is the working struct for protocol code, and it carries fields at +0x6A0 through +0x740. It does not show whether that struct is a `Curl_easy`, a connection object, or a Potassium-owned wrapper. That needs the libcurl struct layout, which is not in this binary. Nothing here supports calling it a Luau global_State.

## Impact on Phase C

1. **Do not byte-copy these install sequences.** They are libcurl SMTP / SMB state-machine code. Copying them would import protocol logic, not a Luau cb install.
2. **Drive cb-install from first principles against runtime.cpp constants**, which are the project's own source of truth: `cb_base = gS+0x6A0`, `interrupt = gS+0x6A8`, `preresume = gS+0x6F8` (runtime/runtime.cpp:94-116 static_assert, per 00 WORKING.md). Those constants were live-proven against RobloxPlayerBeta's Luau in CorvusExec, not against Potassium.
3. **Open risk, not resolved here:** the offset numbers Potassium writes (+0x6A0, +0x6A8, +0x6B8, +0x6F8, +0x700) on its libcurl-side struct match CorvusExec's Luau cb offsets exactly. That is either coincidence of struct layout or a sign that Potassium's Luau cb install lives in a different function not among the three VAs. Next step, if needed: locate Potassium's Luau-side preresume install by xref of the Luau cb slot pattern (not by these VAs) and verify the target struct against RobloxPlayerBeta's own binary.
4. The brief's libcurl-enum claim (`0x19 = CURLE_FTP_WEIRD_SERVER_REPLY`) is not verified and should not be used to label the enum in Phase C.

## Byte-cite index

- FUN_180342380 prologue and install sequence: `REA procedure_assembly 0x180342380`, lines `0x1803423a7` through `0x1803423ef`.
- FUN_18034bb50 prologue (R15/RBX/R12 setup): `REA procedure_assembly 0x18034bb50`, lines `0x18034bb79` through `0x18034bb83`.
- 0x18034C2B0-0x18034C2F5 tail chunk: `REA read_bytes 0x18034C280 len 192`, capstone-disassembled.
- 0x18034C3A0-0x18034C419 F253 region: `REA read_bytes 0x18034C3A0 len 128`, capstone-disassembled.
- SMTP strings: `REA read_bytes 0x180407A18 len 96` and `0x1804079A8 len 96`, XOR-0xC4 decoded.
- SMB string: `REA read_bytes 0x180409850 len 80`, XOR-0xC4 decoded.

## Limitations

- `search_strings` failed twice with an identity mismatch (`Unknown Ghidra Program identity`). The libcurl/Luau string census was therefore done by byte reads and XOR decode, not by REA's string inventory.
- `resolve_containing_procedure` for `0x18034C2DF` returns `not_in_procedure`. Its procedure attribution is by control-flow (JMP into FUN_18034bb50) and not by Ghidra body ranges.
- The entry into the 0x18034C2xx block (what branches to 0x18034C280) is not byte-cited.
- The 0x180409868 offset within the 80-byte blob is computed from the decoded layout, not from a separate read of that address.
- REA was intermittently unavailable (`target_unavailable`, `provider_timeout`, and a 1800 s idle timeout on `open_binary`). Each step reopened the binary first. Capstone was used for raw-byte disassembly where REA returned bytes without a disassembly.
