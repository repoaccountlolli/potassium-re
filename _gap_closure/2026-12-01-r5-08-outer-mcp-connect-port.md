# R5-08: outer Potassium.exe connect port for Decompiler (56535)

Date: 2026-12-01. Static only. pefile 2024.8.26 + capstone 5.0.7, `python -I`. No REA, nothing executed.

Target: `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe` (28,502,528 B, ImageBase `0x140000000`, `.text` VA `0x140001000` VSize `0xE9F2C7`).
Second target (premise check): `...\bin\Potassium.dll` (10,582,016 B, ImageBase `0x180000000`).

Sidecar raw output (1024-B function-start dumps + call-site windows):
- `C:\Users\dasti\Desktop\Potassium-RE\_gap_closure\2026-12-01-r5-08-outer-mcp-connect-port-disasm.txt`
- `C:\Users\dasti\Desktop\Potassium-RE\_gap_closure\2026-12-01-r5-08-outer-mcp-connect-port-windows.txt`

Scratch (rebuildable): `C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\r5-08\` (`scan_literals.py`, `build_index.py`, `outer_index.pkl`, `query.py`, `dump.py`, `window.py`).

---

## 0. Bottom line

1. **No `56535` literal exists in the outer.** No immediate, no ASCII/UTF-16 decimal, no sockaddr pattern, no `0xDCD7` in any `mov` form. The outer does not hardcode the Decompiler port in code or `.rdata`/`.data`.
2. **The outer's only connect path is one wrapper, `0x140AE4D50`.** Its single `connect` import ref is inside it. Its three callers match R4-9.
3. **The port is a runtime value.** It sits in an endpoint descriptor. Helper `0x140AE49E0` turns that descriptor into the `sockaddr` that the wrapper connects with. Port = `rol(word[desc+6], 8)` (IPv4 path). The descriptor is filled from caller state. Writers were not traced.
4. **Premise check:** `decompiler/decompiler.md` puts the HTTP client (the `decompile` UNC) inside Potassium.dll, which runs in Roblox, not in the outer. The outer's connect wrapper may be the MCP/WS client to Potassium.exe's own sockets, not the Decompiler. Not resolved here. See section 6.
5. **Protocol is not determined.** No `POST ` or `HTTP/1.1` string is referenced from the connect callers. No pipe, no file-mapping import.

---

## 1. Literal hunt (outer, all sections)

Every pattern was searched as raw bytes over the full file. Hits were mapped to VA and section.

| pattern | encoding | hits (outer) |
|---|---|---|
| `BA D7 DC 00 00` | `mov edx, 0xDCD7` | 0 |
| `B9 D7 DC 00 00` | `mov ecx, 0xDCD7` | 0 |
| `41 B8 D7 DC 00 00` | `mov r8d, 0xDCD7` | 0 |
| `41 B9/BA/BB`, `B8/BB/BE/BF` + `D7 DC 00 00` | `mov r9d/r10d/r11d/eax/ebx/esi/edi` | 0 |
| `66 B8/BA/B9 D7 DC`, `66 41 B8 D7 DC` | 16-bit `mov ax/dx/cx/r8w` | 0 |
| `66 C7 ... D7 DC` | `mov word [mem], 0xDCD7` | 0 |
| `02 00 DC D7 7F 00 00 01` | sockaddr_in, AF_INET, port BE 56535, 127.0.0.1 | 0 |
| `02 00 D7 DC 7F 00 00 01` | same with port bytes reversed (the brief's pattern; wrong byte order for network-order `sin_port`) | 0 |
| `"56535"` ASCII / UTF-16LE | decimal string | 0 / 0 |
| `"127.0.0.1"` ASCII | host literal | 9 (all `.rdata`: `0x14156D157`, `0x141575199`, `0x141575340`, `0x141581B50`, `0x1415F7EC0`, `0x1415F7F0E`, `0x1415F7F31`, `0x1416DB188`, `0x1416DC968`) |
| `"127.0.0.1"` UTF-16LE | | 0 |
| `"/decompile"` ASCII | route | 1 (`.rdata` `0x1415B52D0`), see section 5 |
| `"POST "` ASCII | HTTP method | 1 (`.rdata` `0x14157C54D`, no xref) |
| `"HTTP/1.1"` ASCII | | 13 (mostly `.rdata`; 6 in `.text`, not traced) |
| `\\.\pipe\` ASCII / UTF-16LE | named pipe prefix | 0 / 0 |
| `"decompiler"` ASCII / `"Decompiler"` UTF-16LE | | 5 (`.rdata` `0x14148BCE9`, `0x141491592`, `0x1415B52A4`, `0x1415B52D1`, `0x1415B5321`) / 0 |

Inner check, `bin/Potassium.dll` (same script): `56535` 0 hits in every encoding, `/decompile` 0, `POST ` 0, `HTTP/1.1` 0, `127.0.0.1` 1 hit. The DLL is XOR-C4 encoded per prior notes, so string absence is not conclusive there.

Port-literal conclusion: the outer does not contain 56535 as a literal. A value that is not a literal must come from runtime data.

---

## 2. Connect path in the outer (xref index, IAT refs)

Index built from a full linear disasm of `.text` (rip-relative and direct call/jmp targets). IAT refs:

| import | refs (VA of referencing insn) |
|---|---|
| `ws2_32!connect` @ IAT `0x140EA20F0` | 1: `0x140AE4D5E` (inside wrapper `0x140AE4D50`) |
| `ws2_32!getaddrinfo` @ IAT `0x140EA20E0` | 1: `0x140B7BF8F` (fn `0x140B7BEA0`) |
| `ws2_32!bind` @ IAT `0x140EA20B8` | 3: `0x140AE4D1E`, `0x140AE74D3`, `0x140B80982` |
| `ws2_32!listen` | 1: `0x140AE74E6` |
| `ws2_32!accept` | 1: `0x140B7C510` |
| `ws2_32!recv` / `send` / `WSASend` | `0x140B999F3` / `0x140B99D93` / `0x140B99D38` |
| `ws2_32!WSASocketW` | 4: `0x140AE4C86`, `0x140AEEE5A`, `0x140B806EC`, `0x140B80730` |
| `kernel32!CreateFileW` | 3: `0x1407F35F7`, `0x140AFE4D4`, `0x140B7EA50` |
| `ntdll!NtCreateNamedPipeFile` | 1: `0x140B84773` (not analyzed) |
| `ntdll!NtCreateFile` | 1: `0x140AEE9C2` |

Not in the IAT (filter checked for `filemapping`, `mapview`): no `CreateFileMapping`, `OpenFileMapping`, or `MapViewOfFile` import. WinHttp and libcurl are not in the outer IAT.

Callers of the connect wrapper `0x140AE4D50` (direct `call` xrefs): `0x140795058`, `0x1407E561D`, `0x140828725`. Three sites, matches R4-9.

---

## 3. Connect wrapper and sockaddr builder (byte-cited, decode of bytes)

### 3.1 Wrapper `0x140AE4D50` (function is 0x31 B, `0x140AE4D50..0x140AE4D80`)

```
140ae4d50: sub rsp, 0x28
140ae4d54: mov rcx, qword ptr [rcx]              ; SOCKET = *rcx
140ae4d57: mov r8d, dword ptr [rdx + 0x80]        ; namelen = desc->namelen (sockaddr struct +0x80)
140ae4d5e: call qword ptr [rip + 0x3bd38c]        ; ws2_32!connect (IAT 0x140EA20F0)
140ae4d64: test eax, eax
140ae4d66: je 0x140ae4d7a                         ; success -> rax=0
140ae4d68: call 0x140b80440                       ; WSAGetLastError path
140ae4d6d: shl rax, 0x20 ; or rax, 2             ; error encoded as (err<<32)|2
140ae4d7a: xor eax, eax                           ; success return 0
```

Signature (inferred from body): `u64 connect_wrap(SOCKET* pSock, sockaddr_storage* sa)`. `sa` is `rdx`, and its `+0x80` dword is the namelen. `connect(*pSock, sa, sa->namelen)`.

### 3.2 Sockaddr builder `0x140AE49E0` (input: endpoint descriptor `rdx`, output: sockaddr `rcx`)

```
140ae49e0: mov rax, rcx                           ; out = sockaddr
140ae49e3: cmp byte ptr [rdx], 1                  ; desc tag
140ae49e6: jne 0x140ae4a30                        ; tag != 1 -> IPv4 path
  ; ---- tag == 1: IPv6 path ----
140ae49e8: movups xmm0, [rdx+4]  ; movups [rax+8], xmm0   ; 16-byte addr
140ae49f0: movzx ecx, word ptr [rdx+0x1c]          ; port (desc +0x1C)
140ae49f4: mov r8d, dword ptr [rdx+0x14]           ; scope
140ae49f8: mov edx, dword ptr [rdx+0x18]           ; scope id
140ae4a1a: mov dword ptr [rax+0x7c], 0
140ae4a21: mov dword ptr [rax+0x18], edx
140ae4a24: mov edx, 0x1c                           ; namelen = 28
140ae4a29: mov r9w, 0x17                           ; family = 0x17 = AF_INET6 (Windows)
140ae4a2e: jmp 0x140ae4a6d
  ; ---- tag != 1: IPv4 path ----
140ae4a30: movzx ecx, word ptr [rdx+6]            ; port stored at desc +6
140ae4a34: rol cx, 8                              ; byte-swap -> network order
140ae4a38: mov r8d, dword ptr [rdx+2]            ; IPv4 addr dword at desc +2
140ae4a3c..140ae4a5b: xorps/movups zero-fill sockaddr
140ae4a63: mov edx, 0x10                          ; namelen = 16
140ae4a68: mov r9w, 2                             ; family = AF_INET
140ae4a6d: mov word ptr [rax], r9w               ; sa->family
140ae4a71: mov word ptr [rax+2], cx              ; sa->port (BE)
140ae4a75: mov dword ptr [rax+4], r8d            ; sa->addr
140ae4a79: mov dword ptr [rax+0x80], edx         ; sa->namelen
140ae4a7f: ret
```

Endpoint descriptor layout (IPv4 path, from the reads above):

| desc offset | width | meaning |
|---|---|---|
| +0 | byte | tag, `!= 1` selects IPv4 |
| +2 | dword | IPv4 address (copied raw) |
| +6 | word (LE in memory) | port, `rol 8` -> network order in sockaddr |

IPv6 path (tag == 1): +4 16-byte address, +0x14 scope, +0x18 scope id, +0x1C word port.

So the wire port is `htons(word[desc+6])`. The value in `desc+6` for each caller is runtime data. For 56535 it would be `0xDCD7` LE in memory, but no code or data in the outer contains that value as a literal (section 1).

### 3.3 Sockaddr construction byte-cites

- Family write `mov r9w, 2` @ `0x140AE4A68` (AF_INET); `mov word ptr [rax], r9w` @ `0x140AE4A6D`.
- Port write `mov word ptr [rax+2], cx` @ `0x140AE4A71` after `rol cx,8` @ `0x140AE4A34`.
- Address write `mov dword ptr [rax+4], r8d` @ `0x140AE4A75`.
- Namelen `mov dword ptr [rax+0x80], edx` @ `0x140AE4A79`, `edx = 0x10`.

---

## 4. Three connect-wrapper callers

Each caller builds a descriptor (32 B copied from caller state), passes it to `0x140AE49E0` to make a sockaddr, then calls the wrapper with `rcx = &SOCKET`, `rdx = sockaddr`.

### 4.1 Caller 1: fn `0x140794F80`, call site `0x140795058` (site +0xD8 into fn)

```
140794fa6: mov rdi, r8
140794fa9: mov r15, rdx                 ; r15 = caller state
...
140795010: lea rax, [r15 + 0x70]        ; descriptor source = r15+0x70
140795014: mov byte ptr [r15 + 0xe9], 1
14079501c: mov rcx, qword ptr [r15 + 0x90]
140795023: mov qword ptr [r15 + 0x98], rcx   ; SOCKET slot at r15+0x98
14079502a: movups xmm0, [rax] ; movups xmm1, [rax+0x10]     ; copy 32 B
140795035: movaps [rbp+0x30], xmm0
140795041: call 0x140ae49e0             ; rcx=rbp-0x58 (sockaddr), rdx=rbp+0x30 (desc)
14079504d: lea rcx, [rax + 0x98]         ; &SOCKET = r15+0x98
140795054: lea rdx, [rbp - 0x58]         ; sockaddr
140795058: call 0x140ae4d50
```

Note: `rax` at 0x140795046 is loaded from `[rbp+0xD8]` (= r15, stored at 0x140795007) before the `lea`. The SOCKET object is at `r15+0x98`.

### 4.2 Caller 2: fn `0x1407E3B70`, call site `0x1407E561D` (site +0x1AAD into fn, beyond the 1024-B dump)

```
1407e55a6: lea rdx, [rsi + 0xe38]          ; descriptor source = rsi+0xe38
1407e55d9: movups xmm0, [rdx]              ; copy 32 B
1407e55e3: movups xmm1, [rdx + 0x10]
1407e55dc: mov qword ptr [rbp + 0x690], rdx
1407e55f5: lea rcx, [rbp + 0x310]         ; sockaddr dst
1407e55fc: lea rdx, [rbp + 0xd0]          ; desc copy
1407e5603: call 0x140ae49e0
1407e5608: mov rax, qword ptr [rbp + 0x7a0]     ; caller state
1407e560f: lea rcx, [rax + 0xe60]                 ; &SOCKET
1407e5616: lea rdx, [rbp + 0x310]                  ; sockaddr
1407e561d: call 0x140ae4d50
```

Reached by the jump-table arm at `0x1407E55A6`. The other arms of that table are not traced.

### 4.3 Caller 3: fn `0x140828140`, call site `0x140828725` (site +0x5E5 into fn, beyond the 1024-B dump)

```
1408286b7: lea rdx, [rdi + 0x2a0]         ; descriptor source = rdi+0x2a0
1408286ea: movups xmm0, [rdx]             ; copy 32 B
1408286f4: movups xmm1, [rdx + 0x10]
1408286ed: mov qword ptr [rbp + 0x380], rdx
1408286f8: movaps [rbp - 0x20], xmm1 ; movaps [rbp - 0x30], xmm0
140828700: lea rcx, [rbp + 0xc0]          ; sockaddr dst
140828707: lea rdx, [rbp - 0x30]          ; desc copy
14082870b: call 0x140ae49e0
140828710: mov rax, qword ptr [rbp + 0x3e0]      ; caller state
140828717: lea rcx, [rax + 0x2c8]               ; &SOCKET
14082871e: lea rdx, [rbp + 0xc0]                ; sockaddr
140828725: call 0x140ae4d50
```

Reached by the jump-table arm at `0x1408286B7`.

### 4.4 Raw disasm of 1024 B from each function start

Full dumps (1024 B from function start, plus the 0x31-B wrapper and windows) are in the sidecar files listed at the top. The 1024-B dumps for callers 2 and 3 do not reach their call sites (offsets +0x1AAD and +0x5E5), so the call-site windows (section 4.2 and 4.3 above, full in the `windows` sidecar) are the operative bytes.

---

## 5. Other sites reached by the outer's network surface

- **getaddrinfo site** `0x140B7BF8F` (fn `0x140B7BEA0`): `call qword ptr [rip+0x32614b]` with `edx = 0` (service = NULL) and `rcx = [rbp+0x168]` (node), `r8 = [rbp+0x130]` (hints), `r9 = [rbp+0x1A0]` (result). **The port is not resolved through getaddrinfo.** The same function stores its own `r9w` argument as a u16 at `0x140B7BECC: mov word ptr [rbp+0x1C6], r9w`, so it is a port-carrying resolver. Its callers were not traced. This is a lead for the descriptor port source.
- **`/decompile` route string** `0x1415B52D0` has one xref, `0x1405D2305: lea rcx, [rip+0xfe2fc4]` (fn `0x1405D1FC0`). The function is a Rust `fmt` site that builds format arguments (`rbp+0x10` / `rbp+0x18` pieces). It is not an HTTP client. Confirmed by the surrounding instructions (no socket call in the window). The string is used as a log or error fragment.
- **`POST `** `0x14157C54D` has zero xrefs (the string is referenced only as an `fmt` piece, not from code).

---

## 6. Protocol, body, response, auth, IPC (what the bytes show)

1. **Protocol:** not determined for the connect callers. The three callers have no `POST ` or `HTTP/1.1` string xref, and there is no WinHttp or libcurl import. The connected socket's `send`/`recv`/`WSASend` sites (`0x140B999F3`, `0x140B99D38`, `0x140B99D93`) were not disassembled, so no request framing is claimed.
2. **Request body / response handling:** not determined (depends on protocol above).
3. **Auth header:** not determined.
4. **Named pipe:** no `\\.\pipe\` literal in the outer, no UTF-16 pipe literal, and no `potassium-decompiler` string. `NtCreateNamedPipeFile` has one ref at `0x140B84773`, not analyzed. Not ruled out.
5. **Memory-mapped file:** no `CreateFileMapping`, `OpenFileMapping`, or `MapViewOfFile` in the IAT. Dynamic resolution not checked. Not ruled out.
6. **pid/tid handoff:** not checked.
7. **Premise check (inner DLL):** `decompiler/decompiler.md` (lines 23, 348-351) puts the `decompile` UNC and its `POST http://127.0.0.1:<port>/decompile` inside Potassium.dll in Roblox. The `bin/Potassium.dll` scan shows no `56535`, no `/decompile`, no `POST `, and one `127.0.0.1`, but the DLL is XOR-C4 encoded, so this is inconclusive. If the Decompiler client lives in the inner DLL, the outer's connect wrapper is not the Decompiler client.

---

## 7. Open items (not verified)

- Writers of the endpoint descriptor for each caller: `[r15+0x70]` (caller 1), `[rsi+0xe38]` (caller 2, arm `0x1407E55A6`), `[rdi+0x2a0]` (caller 3, arm `0x1408286B7`). Trace these back to the code that fills the port at `desc+6` (IPv4) or `desc+0x1C` (IPv6).
- Callers of the port-carrying resolver `0x140B7BEA0` (`r9w` port argument).
- Whether the `0x140B999F3` / `0x140B99D38` / `0x140B99D93` I/O region implements HTTP framing.
- Whether `NtCreateNamedPipeFile` at `0x140B84773` creates `potassium-decompiler`-style pipe.

Port literal location in outer: **none found** (section 1). Full URL or sockaddr byte cite with a constant port: **none** (the port is runtime; the sockaddr builder is at section 3.2).
