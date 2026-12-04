# R3-06: Decompiler.exe POST /decompile handler (byte-cited)

Date: 2026-12-01
Target: `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\bin\Decompiler.exe`
SHA256: `EB9CDC2394B3A807DE2EDB19D7DC1B8115227E4BC5686A93CD9F712DE5B4952F` (2,788,352 bytes, matches brief)
Tools: pefile + capstone (Python `-I`), no REA, no execution of the target.
Outer: `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe` (28,502,528 bytes), scanned read-only.

Convention: VA = absolute (ImageBase 0x140000000). `fo` = file offset. "not verified" marks claims not traced to bytes.

## 0. Corrections to the round-1 premises

| Premise | Finding |
|---|---|
| "Rust nightly MSVC + embedded cpp-httplib" | Mixed. Rust nightly-x86_64-pc-windows-msvc is confirmed (panic paths `C:\Users\Admin\.rustup\toolchains\nightly-x86_64-pc-windows-msvc`, rustc `e370b60c...`, crates rayon-core-1.12.1, parking_lot_core-0.9.10, rustc-demangle-0.1.27, luau-lifter/cfg/restructure/ast). The HTTP server is C++ cpp-httplib compiled in-binary (RTTI `httplib::Server`, `Server::routing`, `create_server_socket`). Import table also pulls MSVCP140.dll and VCRUNTIME140.dll. |
| "9,379 unwind entries" | Confirmed: `.pdata` parses to 9,379 RUNTIME_FUNCTION entries. |
| "HTTP server on 127.0.0.1 serving POST /decompile" | Confirmed. Only one route registration exists (`Server::Post` call at VA 0x1401BC0AB). |
| "Port" | Ephemeral port (bind to port 0). Details in section 3. |
| "Dump header says v14 unsupported" | Not reproduced by this binary's gate. The version gate accepts bytecode version 4..15 (0x04..0x0F). v14 passes it. See section 6. |
| "Standalone (no Potassium link)" | Partly. Decompiler.exe imports nothing from Potassium.dll. Outer Potassium.exe launches it (section 7). `bin\Potassium.dll` contains a `127.0.0.1` GET literal (0x4E58B8), not related to port 0 server. |

## 1. PE layout and imports

Sections (VA / vsize / raw / flags):

| Section | VA | VSize | Raw | Chars |
|---|---|---|---|---|
| .text | 0x1000 | 0x1F5611 | 0x400 | 0x60000020 |
| .rdata | 0x1F7000 | 0x86BD8 | 0x1F5C00 | 0x40000040 |
| .data | 0x27E000 | 0x164C1 | 0x27C800 | 0xC0000040 |
| .pdata | 0x295000 | 0x1B7A4 | 0x28B800 | 0x40000040 |
| .rsrc | 0x2B1000 | 0x1E0 | 0x2A7000 | 0x40000040 |
| .reloc | 0x2B2000 | 0x1914 | 0x2A7200 | 0x42000040 |

Entry RVA 0x1E2570 (VA 0x1401E2570). Exports: none. Subsystem 3 (console).

Network imports (WS2_32.dll, IAT VA):
- `socket` 0x1401F74A8, `WSASocketW` 0x1401F74C8, `setsockopt` 0x1401F7528
- `bind` 0x1401F74F0, `listen` 0x1401F74D8, `WSAAccept` 0x1401F74D0
- `getsockname` 0x1401F7498, `getpeername` 0x1401F7500, `recv` 0x1401F7508, `send` 0x1401F74A0
- `getaddrinfo` 0x1401F74C0, `WSAStartup` 0x1401F74B8, `shutdown` 0x1401F74E0, `closesocket` 0x1401F74E8

Other notable: `WriteConsoleA/W`, `WriteFile`, `NtWriteFile` (0x1401F7700), `CreateThread`, `bcryptprimitives!ProcessPrng` (0x1401F76F0). No `CreateProcess*` in this binary. No `ws2_32!WSAPoll` use traced (it is imported at 0x1401F7510, not traced).

## 2. Entry chain

- `0x1401E2570` = PE entry (CRT start).
- `0x1401E23F0` = CRT common-main. Calls `_initterm_e` tables (strings-table at 0x1401F7788 / 0x1401F77A8).
- `0x1401E24FA: call 0x1401BBE80` = user main body (no argc/argv use in 0x1401BBE80 verified; CRT reads `__p___argc/argv` at 0x1401E2ECA/ED0 only in CRT code).
- `0x1401BBE80` (size 0x2D2) = server setup: builds listener, registers `/decompile`, binds, listens, runs accept loop.

## 3. Port binding

Byte-cited chain:

1. `0x1401BBE80`: `lea rdx, [rip+0x60257]` at 0x1401BC0D2 → VA 0x14021C330 = `"127.0.0.1"`, `mov r8d, 9` (0x1401BC0CC). Call `0x1401B77E0` at 0x1401BC0F0 with `rdx = &std::string("127.0.0.1")`, `rcx = server`.
2. `0x1401B77E0` (bind wrapper, not verified name): at 0x1401B78A3..0x1401B78B4 it zero-fills a 16-byte struct at `[rbp-0x21]`, loads a 16-byte constant from VA 0x14021D610 (bytes `00 00 00 00 00 00 00 00 0F 00 00 00 00 00 00 00`) into `[rbp-0x11]`. The first dword at `[rbp-0x11]` (i.e., field +0x10 of the struct) is **0**. Then `call 0x1401BE4D0` at 0x1401B78D7 with `rcx = host ("127.0.0.1")`, `rdx = &struct`.
3. `0x1401BE4D0` (socket create + bind + listen, not verified name):
   - `WSASocketW` 0x1401BE61A (`r8d = [rbx+0xC]`, `edx = [rbx+8]`)
   - `setsockopt(level=6, opt=1)` 0x1401BE66C (IPPROTO_TCP, TCP_NODELAY = 1, from `edx=6, r8d=1`)
   - `setsockopt(level=0x29, opt=0x1B)` 0x1401BE696 (IPPROTO_IPV6, IPV6_V6ONLY)
   - `bind(…, [rbx+0x10])`: `mov r8d, dword ptr [rbx+0x10]` at 0x1401BE6B3, `call [bind]` at 0x1401BE6BE. Value of `[rbx+0x10]` = 0 (from step 2).
   - `listen(…, 5)`: `mov edx, 5` at 0x1401BE6C8, `call [listen]` at 0x1401BE6D0. Backlog = 5.
4. `0x1401BE4D0` returns the socket in `rax`. `0x1401B77E0` returns an int used at `0x1401BC0F5`: `cmp eax, -1`. On failure a flag byte `[rbp+0x129]` is set (xchg at 0x1401BC0FF). On success `call 0x1401B7940` (listen_after_bind wrapper, not verified name) at 0x1401BC113.
5. Port recovery: `getsockname` is called in `0x1401BBB6F` (fn 0x1401BBAC0). That function is only referenced via vtable slot VA 0x14021CF68 (not verified which class). It is not on the path to a print.

**Port constant: 0 (ephemeral, OS-assigned).** Configurable: no. No argv or env read in the main path (no `GetEnvironmentVariable` call traced in 0x1401BBE80; `GetEnvironmentVariableA/W` imports exist but their call sites were not traced to this path).

**Port disclosure: not found in this binary.** No "listen" / "port" / "started" string in the binary other than cpp-httplib internals (`REMOTE_PORT`, `LOCAL_PORT`, `LOCAL_ADDR`). Console writer `0x1401DC690` (uses `GetConsoleScreenBufferInfo`, `WriteConsoleA`, `WriteFile`, `fputs` via `0x1401DC7C7`) has no port-formatted string referenced in the 0x1401BBE80 path. How the parent learns the port: **not determined**. Next step: trace the outer Potassium.exe connect side (not done in this pass).

## 4. Route registration and handler

Route table entry:
- `0x1401BC089: lea rdx, [rip+0x60290]` → VA 0x14021C320 = `"/decompile"` (len 10, `mov r8d, 0xA` at 0x1401BC083).
- `0x1401BC095: call 0x1401BE3D0` = `std::string` assign(ptr, len) (not verified name; ctor-from-literal).
- `0x1401BC0AB: call 0x1401B45B0` = `Server::Post(pattern, handler)` (cpp-httplib; identified by call shape and RTTI, not symbol-verified). cpp-httplib route-validation literals exist at VA 0x14021C130 (`"Encountered path parameter '"`) and 0x14021C108 (`"' multiple times in route pattern '"`); their xref to 0x1401B45B0 was not traced.
- Handler object: `std::function`-like on the stack at `[rbp+0x10]`, vtable VA 0x14021D4C0 (`mov qword ptr [rbp+0x10], rax` with `rax = 0x14021D4C0` at 0x1401BC066, via `lea rax, [rip+0x6145A]` at 0x1401BC05F).
- Vtable slot 2 (+0x10) = VA 0x1401C5360 = `jmp 0x1401BC160`. **Handler body = VA 0x1401BC160.**
- Slot 3 (+0x18) = VA 0x1401C5350 returns typeinfo ptr 0x140288030 (target-type query, not verified).

The `Post` call is the only `Post` in the binary's route path. No `Get`, `Put`, `Patch` registration traced. The `PATCH`/`DELETE` strings (0x14021C0B8, 0x14021C0C0) exist in the cpp-httplib method table, not in this route.

## 5. Handler body and request/response

Full body (0x1401BC160..0x1401BC1FA, verified):

```
0x1401bc160: mov [rsp+8], rbx ; mov [rsp+0x18], r8     ; r8 = Response&, rdx = Request&
             mov rdi, r8
             lea rcx, [rdx+0x90]                      ; req string buffer
             cmp qword [rdx+0xa8], 0xf ; jbe ; mov rcx, [rcx]   ; SSO check
             mov r8b, 0xcb
             mov rdx, [rdx+0xa0]                      ; req string size
             call 0x140008B30                         ; Rust decompile(ptr, len, flags=0xCB)
             mov rbx, rax
             ... std::string("text/plain") ...          ; 0x14021BD20, len 10 at 0x1401BC1BB
             mov rcx, rbx ; call 0x1401E2E5E          ; result -> c_str (not verified)
             lea r9, [rsp+0x40] ; mov r8, rax ; mov rdx, rbx ; mov rcx, rdi
             call 0x1401B26A0                         ; response builder (not verified name)
             ... destroy temp std::string ...
             mov rcx, rbx ; call 0x1400095D0          ; drop Rust result (not verified)
```

Verified facts:
- **Request body is raw bytes.** The handler reads `req+0x90` (buffer) and `req+0xA0` (size) (MSVC std::string SSO layout, buffer/size/cap at +0/+0x10/+0x18 of the string). No JSON parser is referenced from this handler. No key literal is referenced. No `Content-Type` header is read here. `"application/json"` (VA 0x14021BED8) is referenced only from 0x1401AEFE6 (cpp-httplib response path, not this handler).
- **Flags byte 0xCB** is passed to the Rust decompile entry. Its meaning was not traced (stored at `[rbp+0x75]` in 0x140008B30).
- **Response content type = `text/plain`** (VA 0x14021BD20, 10 chars, literal referenced by handler at 0x1401BC1B2, verified). Body = the Rust result's byte buffer via `0x1401E2E5E`.
- **Status code**: no write to a status field appears in the handler body; the default from `Response` applies (not traced).
- Response builder `0x1401B26A0` writes the header key `"Content-Type"` (VA 0x14021BFA8, len 12, `mov r8d, 0xC` at 0x1401B26DE) into a case-insensitive map (ctype table at VA 0x14021D000 used for `tolower`). Exact body/status fields not traced.

Request schema (summary): `POST /decompile`, body = raw Luau bytecode bytes, any Content-Type accepted by the handler.
Response schema (summary): `200` (default, not verified), `Content-Type: text/plain`, body = decompiled source text as bytes.

Not verified: whether the lifted text is returned verbatim or prefixed. The `"-- Error: "` literal (VA 0x1401F7A11) exists; its xref was not traced.

## 6. Bytecode version gate

Entry function `0x140035500` (fn range 0x140035500, size not traced). Inputs: `rcx` = out, `rdx` = data pointer, `r8` = length.

Verified sequence:
- `0x14003552F: movzx ecx, byte [rax]` (first byte = version).
- `0x14003553C: test cl, cl ; je 0x1400355AF` → **version 0 = error path** (0x1400355AF parses an error message via `0x140053D50`).
- `0x140035540: lea eax, [rcx-4]`
- `0x140035543: cmp al, 0xB ; jae 0x140035698`
- `0x140035698: ... call 0x1401E4DA0` = `panic_fmt` with pieces at VA 0x1401FD3C8 (`"Unsupported bytecode version: "`, len 30 = 0x1E, verified from .rdata bytes `1E "Unsupported bytecode version: "`) and arg at 0x1401FD418. Reached from `0x1400356AB/0x1400356B2`.

**Accepted bytecode versions: 4..15 (0x04..0x0F)**, i.e., `(v-4) <= 0xB`. Version 0 is the error marker. Versions 1..3 and 16..255 are rejected with the panic above.

Types-version gate in `0x140118730` (luau-lifter chunk path):
- `0x140118760: cmp byte [rbp+0x240], 4 ; jb 0x14011879F` → types check applied only when the bytecode version is >= 4.
- `0x140118772: movzx r10d, byte [rdx]` ; `0x140118776: cmp r10b, 3 ; ja 0x1401197E9` → **types version accepted: 0..3**.
- `0x1401197E9: lea rcx, [rip+0xF630E]` → VA 0x14020FAFE = `"unsupported types version"` (verified, referenced only from 0x1401197EC).
- Caveat: `[rbp+0x240]` is the stored version byte; its source was not traced to the `0x140035500` byte. Treat as "not verified" for identity.

Discrepancy: the dump header claim "stopped understanding Luau bytecode v14" does not match this gate (v14 accepted). If the lifter fails at v14, the failure is downstream (opcode table or type path) and is not covered here.

## 7. Error strings catalog

Verified VA and xref (fn in which referenced):

| VA | String | Xref fn | Notes |
|---|---|---|---|
| 0x1401F7DB0 | `Null pointer` | 0x140008B30 (site 0x140008B8E) | decompile entry guard when `rcx == 0` |
| 0x1401FD3C8 | `Unsupported bytecode version: ` | 0x140035500 (via `lea` 0x1400356AB) | version gate, section 6 |
| 0x14020FAFE | `unsupported types version` | 0x140118730 (0x1401197EC) | types gate, section 6 |
| 0x1401F7AE8 | `failed to decompile: function too large to decompile (` | 0x140005FC0 (0x14000605D) | size limit; `" basic blocks, limit "` at 0x1401F7B21 |
| 0x1402042F0 | `failed to decompile: ` | not located (no RIP xref; likely ABS piece table) | generic decompile failure prefix |
| 0x1402042D8 | `Unknown Source of Error` | 0x14007B570 | error Display fallback |
| 0x1401FD3E9 | `luau-lifter\src\deserializer\bytecode.rs` | ABS 0x1401FD418 | panic location |
| 0x14020FAD8 | `luau-lifter\src\deserializer\chunk.rs` | 0x1401D4D64, 0x1401E09D0 | panic location |
| 0x14020FB30 | `luau-lifter\src\deserializer\function.rs` | 0x14019E430, 0x1401E0A32 | panic location |
| 0x1401F7930 | `luau-lifter\src\lib.rs` (panic location, `Error`) | 0x140008B30, 0x1401EC3D0 | |
| 0x14021B7A8 | `invalid stoll argument` | 0x1401B08A0 | cpp-httplib range parse |
| 0x14021BB78 | `Request Header Fields Too Large` | 0x140120230 | cpp-httplib status |
| 0x14021B738 | `Unknown exception` | not traced | cpp-httplib catch-all |
| 0x14021BA50 | `Payload Too Large` | 0x1401ACF9F | cpp-httplib |
| 0x14021BA78 | `Unsupported Media Type` | 0x1401ACFAF | cpp-httplib (generic, not handler-specific) |
| 0x14021BC00 | `HTTP Version Not Supported` | 0x1401AD03F | cpp-httplib |
| 0x14021BED8 | `application/json` | 0x1401AEFE6 | cpp-httplib, not handler |
| 0x14021BD20 | `text/plain` | handler 0x1401BC1B2 | handler response type |
| 0x14021C320 | `/decompile` | 0x1401BC08C | only route |
| 0x14021C330 | `127.0.0.1` | 0x1401BC0D5 | bind host |
| 0x140201EA0 | `code` | 0x14005E5D1 | Rust error variant name |
| 0x140203700 area | `called Result::unwrap() on an Err value` | many | generic Rust panic |

Fallback paths: `Request Header Fields Too Large`, `Payload Too Large`, `Unsupported Media Type` are cpp-httplib framework responses, not decompiler-specific.

## 8. Launch chain (outer Potassium.exe)

Scan of `Potassium.exe` (read-only):
- Strings (fo / VA):
  - `Decompiler.exe` at fo 0x148FD80 / VA 0x141491580 (block `Decompiler.exe` + `src\decompiler.rs`).
  - `could not start {path}: {err}... is missing from th...` at VA 0x1414915B8 (UTF-8 block, truncated in dump).
  - `decompiler: exited unexpectedly, restarting in` at fo 0x15B3AA4 region.
  - Hash manifest entry `potassium.pro/hashes ... Potassium.dll ... Potassium.exe Decompiler.exe` at fo 0x156B5C2, and `https://files.potassium.pro/` in the same block.
  - Luau API decl `declare function decompile(target: Function | LuaSourceContainer | string): string` at fo 0x156AFA9 (Potassium-side type stub, not the same as the binary's `decompile` route).
- Import: `CreateProcessW` IAT slot VA 0x140EA1AC8 (pefile, verified). `CreateProcessA` not imported.
- Call sites of `CreateProcessW` (direct `call [rip+...]`): one, at VA 0x140B89AEC, inside fn 0x140B85C30..0x140B8A29D (Rust `std::process::Command` spawn region, cites `rustc\...\sys\windows\process.rs`-style path).
- Callers of fn 0x140B85C30: 0x140B91069 (fn 0x140B91040), 0x140B910F4 (fn 0x140B910B0), 0x140B915C9 (fn 0x140B91590).
- Chain traced: fn 0x14010FF50 (has a `lea` into the `could not start` block at VA 0x140110051 → 0x1414915B8) → `call 0x140B91040` at 0x14011002A → `call 0x140B85C30` at 0x140B91069 → `call [CreateProcessW]` at 0x140B89AEC.
- Other `Decompiler.exe` refs: 0x14010F933 (fn 0x14010F900), 0x14010FDEA (fn 0x14010FB40), 0x14011040B and 0x1401104AD (fn 0x1401103D0), 0x14017BFCC (fn 0x14017BD90), 0x140190954 (fn 0x140190750). Their roles not traced.

Launch arguments: none traced. Decompiler main (0x1401BBE80) reads no argv (section 2/3). The outer side presumably launches with no arguments and a working directory of `bin\` (not verified).

Not verified: which Potassium thread owns the spawn/supervise loop, the working directory, and how the outer side discovers the ephemeral port (section 3). That last item blocks any client integration.

## 9. Open items (not verified)

1. Ephemeral port discovery: the outer side must find the port by some mechanism not present in Decompiler.exe's output. Trace the outer connect side (the `127.0.0.1` HTTP GET literal in `bin\Potassium.dll` at 0x4E58B8 is a candidate; not traced).
2. Response status and exact body field sources in `0x1401B26A0` and `0x1401E2E5E`.
3. Meaning of flags byte 0xCB passed into the Rust decompile entry (0x140008B30).
4. Luau v14 rejection claim: not reproduced by the version gate. Trace the lifter opcode table (`LOP_` table at VA 0x14020FB88) for a v14-specific failure.
5. Who calls 0x1401BBAC0 (getsockname helper) through vtable slot 0x14021CF68.
6. `"failed to decompile: "` (VA 0x1402042F0) xref site not located.

## 10. Verification commands used

- `python -I` with pefile 2024.8.26, capstone 5.0.7 (scratchpad scripts `s1.py`..`s12.py`, `dis.py`).
- Byte-level RIP scan over `.text` for all rel32 targets into `.rdata` (string xrefs), ABS scan over `.rdata`/`.data`.
- Full string dump of `.rdata`/`.data` printable runs (2,191 strings).
