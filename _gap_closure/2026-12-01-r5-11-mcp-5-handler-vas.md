# R5-11 - rmcp tool handler VAs in outer Potassium.exe

Date: 2026-12-01. Target: `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe`, 28,502,528 B, SHA256 f598bb944f5b83171dddd29e2633c1be0e37c9e9b1ae7d22d41d4843897259d1. ImageBase 0x140000000.

Method: pefile section + pdata parse, capstone x86-64 linear disasm of `.text`, rip-relative LEA xref scan, direct E8 call scan, absolute-qword scan of `.rdata`. No REA. Scratch scripts: `scratchpad\r511\`.

All addresses below are VA (ImageBase + RVA). Body disasm is the first 256 bytes of the function, cut at an instruction boundary.

## 0. Result summary

The R3-8 VAs `0x1402eee80`, `0x1402eefc0`, `0x1402ef270` are **route builders**, not handlers. Each builder writes name + description + schema into a 0xB8-byte route, and the route is pushed into the router Vec. The runtime handler for each tool is a `dyn Fn` vtable thunk (one per tool). The thunk calls a per-tool body that takes the args pointer and boxes a 0x60-byte future.

| tool | name VA (len) | description VA (len) | builder VA | vtable VA | thunk VA | body VA (size) |
|---|---|---|---|---|---|---|
| `tabs` | 0x141574fc1 (4) | 0x1415753ef (0x8b) | 0x1402eed10 | 0x14157bc98 | 0x140354d50 | 0x1402dd040 (509 B) |
| `list_clients` | 0x1415755f4 (12) | 0x14157557e (0x76) | 0x1402eee80 | 0x14157bcc8 | 0x140355990 | 0x1402dc940 (253 B) |
| `execute_script` | 0x14157591a (14) | 0x141575898 (0x82) | 0x1402ef270 | 0x14157bc68 | 0x140355c60 | 0x1402dcaa0 (1109 B) |
| `read_console` | 0x1415756fa (12) | 0x141575670 (0x8a) | 0x1402eefc0 | 0x14157bc38 | 0x140355c30 | 0x1402dd300 (501 B) |
| `clear_console` | 0x141575843 (13) | 0x141575793 (0xb0) | 0x1402ef130 | 0x14157bcf8 | 0x140355bb0 | 0x1402dc770 (366 B) |

Byte-verified: name VA + name len (builder LEA + `mov qword [rbp-0x30], len`), description VA + len (builder LEA + `mov qword [rbp+0x18|0x20], len`), builder -> install -> vtable -> thunk -> body (direct calls and `.rdata` absolute qwords, listed below). The dyn-dispatch from the route to the thunk at runtime is not byte-traced (no direct caller of any thunk exists).

## 1. Registry / dispatcher

- Constructor `tool_router()` = 0x1402ede20 (RVA 0x2EDE20). It calls, in order: list_clients builder (0x2EEE80), install 0x364A90, execute_script builder (0x2EF270), install 0x364C20, read_console builder (0x2EEFC0), install 0x364900, clear_console builder (0x2EF130), install 0x3645E0, tabs builder (0x2EED10), install 0x364770. Call sites at RVA 0x2EDEF5..0x2EE036.
- After each builder, `tool_router()` calls `0x140e6f2f0` (e.g. 0x2EDF15, 0x2EDF57, 0x2EDF99). Each builder's route is 0xB8 bytes (`mov r8d, 0xb8` inside `add_route` at RVA 0x93B7A0). Thunk stack copies use `mov r8d, 0xc0` and the same callee. The callee's exact role (memcpy vs Vec push) is not byte-verified. The router container is not byte-verified either; a Vec<ToolRoute> is the working assumption. No map or sorted table was found.
- Name-literal xrefs: exactly one `lea rdx, [name]` per tool, all inside its builder. No other `.text` code references the tool-name literals, so name matching happens in generic rmcp code (not located here).
- Per-tool auth gate: none seen in the first 256 B of any body. Not verified beyond that.

## 2. Per-tool detail

### 2.1 `tabs`

- name VA 0x141574fc1 (RVA 0x1574fc1), len 4
- description VA 0x1415753ef (RVA 0x15753ef), len 139
- builder 0x1402eed10; install 0x140364770; vtable 0x14157bc98; thunk 0x140354d50; body 0x1402dd040 (509 B)

Thunk (45 B, dispatch entry):

```
00354d50  56                         push rsi
00354d51  4881ece0000000             sub rsp, 0xe0
00354d58  488d742420                 lea rsi, [rsp + 0x20]
00354d5d  41b8c0000000               mov r8d, 0xc0
00354d63  4889f1                     mov rcx, rsi
00354d66  e885a5b100                 call 0x140e6f2f0
00354d6b  4889f1                     mov rcx, rsi
00354d6e  e8cd82f8ff                 call 0x1402dd040
00354d73  90                         nop
00354d74  4881c4e0000000             add rsp, 0xe0
00354d7b  5e                         pop rsi
00354d7c  c3                         ret
```

Body first 256 B (0x1402dd040):

```
002dd040  55                         push rbp
002dd041  56                         push rsi
002dd042  57                         push rdi
002dd043  53                         push rbx
002dd044  4881ecd8010000             sub rsp, 0x1d8
002dd04b  488dac2480000000           lea rbp, [rsp + 0x80]
002dd053  48c78550010000feffffff     mov qword ptr [rbp + 0x150], 0xfffffffffffffffe
002dd05e  4889ca                     mov rdx, rcx
002dd061  488d8df8000000             lea rcx, [rbp + 0xf8]
002dd068  48899548010000             mov qword ptr [rbp + 0x148], rdx
002dd06f  e86c89e7ff                 call 0x1401559e0
002dd074  48b80100000000000080       movabs rax, 0x8000000000000001
002dd07e  483985f8000000             cmp qword ptr [rbp + 0xf8], rax
002dd085  0f8596000000               jne 0x1402dd121
002dd08b  0f108500010000             movups xmm0, xmmword ptr [rbp + 0x100]
002dd092  0f108d10010000             movups xmm1, xmmword ptr [rbp + 0x110]
002dd099  0f109520010000             movups xmm2, xmmword ptr [rbp + 0x120]
002dd0a0  0f109d30010000             movups xmm3, xmmword ptr [rbp + 0x130]
002dd0a7  0f115dd8                   movups xmmword ptr [rbp - 0x28], xmm3
002dd0ab  0f1155c8                   movups xmmword ptr [rbp - 0x38], xmm2
002dd0af  0f114db8                   movups xmmword ptr [rbp - 0x48], xmm1
002dd0b3  0f1145a8                   movups xmmword ptr [rbp - 0x58], xmm0
002dd0b7  48c745a002000000           mov qword ptr [rbp - 0x60], 2
002dd0bf  e8fc3fd2ff                 call 0x1400010c0
002dd0c4  b960000000                 mov ecx, 0x60
002dd0c9  ba08000000                 mov edx, 8
002dd0ce  e8ad3fd2ff                 call 0x140001080
002dd0d3  4885c0                     test rax, rax
002dd0d6  488b9d48010000             mov rbx, qword ptr [rbp + 0x148]
002dd0dd  0f8427010000               je 0x1402dd20a
002dd0e3  4889c6                     mov rsi, rax
002dd0e6  0f1045f0                   movups xmm0, xmmword ptr [rbp - 0x10]
002dd0ea  0f114050                   movups xmmword ptr [rax + 0x50], xmm0
002dd0ee  0f1045e0                   movups xmm0, xmmword ptr [rbp - 0x20]
002dd0f2  0f114040                   movups xmmword ptr [rax + 0x40], xmm0
002dd0f6  0f1045a0                   movups xmm0, xmmword ptr [rbp - 0x60]
002dd0fa  0f104db0                   movups xmm1, xmmword ptr [rbp - 0x50]
002dd0fe  0f1055c0                   movups xmm2, xmmword ptr [rbp - 0x40]
002dd102  0f105dd0                   movups xmm3, xmmword ptr [rbp - 0x30]
002dd106  0f115830                   movups xmmword ptr [rax + 0x30], xmm3
002dd10a  0f115020                   movups xmmword ptr [rax + 0x20], xmm2
002dd10e  0f114810                   movups xmmword ptr [rax + 0x10], xmm1
002dd112  0f1100                     movups xmmword ptr [rax], xmm0
002dd115  488d3d94782901             lea rdi, [rip + 0x1297894]
002dd11c  e9cf000000                 jmp 0x1402dd1f0
002dd121  0f108538010000             movups xmm0, xmmword ptr [rbp + 0x138]
002dd128  0f2945e0                   movaps xmmword ptr [rbp - 0x20], xmm0
002dd12c  0f1085f8000000             movups xmm0, xmmword ptr [rbp + 0xf8]
002dd133  0f108d08010000             movups xmm1, xmmword ptr [rbp + 0x108]
```

### 2.2 `list_clients`

- name VA 0x1415755f4 (RVA 0x15755f4), len 12
- description VA 0x14157557e (RVA 0x157557e), len 118
- builder 0x1402eee80; install 0x140364a90; vtable 0x14157bcc8; thunk 0x140355990; body 0x1402dc940 (253 B)

Thunk (45 B, dispatch entry):

```
00355990  56                         push rsi
00355991  4881ece0000000             sub rsp, 0xe0
00355998  488d742420                 lea rsi, [rsp + 0x20]
0035599d  41b8c0000000               mov r8d, 0xc0
003559a3  4889f1                     mov rcx, rsi
003559a6  e84599b100                 call 0x140e6f2f0
003559ab  4889f1                     mov rcx, rsi
003559ae  e88d6ff8ff                 call 0x1402dc940
003559b3  90                         nop
003559b4  4881c4e0000000             add rsp, 0xe0
003559bb  5e                         pop rsi
003559bc  c3                         ret
```

Body first 256 B (0x1402dc940):

```
002dc940  55                         push rbp
002dc941  56                         push rsi
002dc942  4881ecf8000000             sub rsp, 0xf8
002dc949  488dac2480000000           lea rbp, [rsp + 0x80]
002dc951  48c74570feffffff           mov qword ptr [rbp + 0x70], 0xfffffffffffffffe
002dc959  48894d68                   mov qword ptr [rbp + 0x68], rcx
002dc95d  488b81b8000000             mov rax, qword ptr [rcx + 0xb8]
002dc964  488b10                     mov rdx, qword ptr [rax]
002dc967  4883c210                   add rdx, 0x10
002dc96b  488d4da0                   lea rcx, [rbp - 0x60]
002dc96f  e8bc1fd3ff                 call 0x14000e930
002dc974  0f1045a0                   movups xmm0, xmmword ptr [rbp - 0x60]
002dc978  488b45b0                   mov rax, qword ptr [rbp - 0x50]
002dc97c  0f114500                   movups xmmword ptr [rbp], xmm0
002dc980  48894510                   mov qword ptr [rbp + 0x10], rax
002dc984  48894518                   mov qword ptr [rbp + 0x18], rax
002dc988  488d4da0                   lea rcx, [rbp - 0x60]
002dc98c  4889ea                     mov rdx, rbp
002dc98f  e83cf2e2ff                 call 0x14010bbd0
002dc994  0f1045a0                   movups xmm0, xmmword ptr [rbp - 0x60]
002dc998  0f104db0                   movups xmm1, xmmword ptr [rbp - 0x50]
002dc99c  0f1055c0                   movups xmm2, xmmword ptr [rbp - 0x40]
002dc9a0  0f105dd0                   movups xmm3, xmmword ptr [rbp - 0x30]
002dc9a4  0f294500                   movaps xmmword ptr [rbp], xmm0
002dc9a8  0f294d10                   movaps xmmword ptr [rbp + 0x10], xmm1
002dc9ac  0f295520                   movaps xmmword ptr [rbp + 0x20], xmm2
002dc9b0  0f295d30                   movaps xmmword ptr [rbp + 0x30], xmm3
002dc9b4  0f1045e0                   movups xmm0, xmmword ptr [rbp - 0x20]
002dc9b8  0f294540                   movaps xmmword ptr [rbp + 0x40], xmm0
002dc9bc  0f1045f0                   movups xmm0, xmmword ptr [rbp - 0x10]
002dc9c0  0f294550                   movaps xmmword ptr [rbp + 0x50], xmm0
002dc9c4  e8f746d2ff                 call 0x1400010c0
002dc9c9  b960000000                 mov ecx, 0x60
002dc9ce  ba08000000                 mov edx, 8
002dc9d3  e8a846d2ff                 call 0x140001080
002dc9d8  4885c0                     test rax, rax
002dc9db  744f                       je 0x1402dca2c
002dc9dd  0f284550                   movaps xmm0, xmmword ptr [rbp + 0x50]
002dc9e1  0f114050                   movups xmmword ptr [rax + 0x50], xmm0
002dc9e5  0f284540                   movaps xmm0, xmmword ptr [rbp + 0x40]
002dc9e9  0f114040                   movups xmmword ptr [rax + 0x40], xmm0
002dc9ed  0f284500                   movaps xmm0, xmmword ptr [rbp]
002dc9f1  0f284d10                   movaps xmm1, xmmword ptr [rbp + 0x10]
002dc9f5  0f285520                   movaps xmm2, xmmword ptr [rbp + 0x20]
002dc9f9  0f285d30                   movaps xmm3, xmmword ptr [rbp + 0x30]
002dc9fd  0f115830                   movups xmmword ptr [rax + 0x30], xmm3
002dca01  0f115020                   movups xmmword ptr [rax + 0x20], xmm2
002dca05  0f114810                   movups xmmword ptr [rax + 0x10], xmm1
002dca09  0f1100                     movups xmmword ptr [rax], xmm0
002dca0c  488b4d68                   mov rcx, qword ptr [rbp + 0x68]
002dca10  4889c6                     mov rsi, rax
002dca13  e838c90100                 call 0x1402f9350
002dca18  488d15917f2901             lea rdx, [rip + 0x1297f91]
002dca1f  4889f0                     mov rax, rsi
002dca22  4881c4f8000000             add rsp, 0xf8
002dca29  5e                         pop rsi
002dca2a  5d                         pop rbp
002dca2b  c3                         ret
002dca2c  b908000000                 mov ecx, 8
002dca31  ba60000000                 mov edx, 0x60
002dca36  e8c80ebc00                 call 0x140e9d903
002dca3b  0f0b                       ud2
002dca3d  0f1f00                     nop dword ptr [rax]
```

### 2.3 `execute_script`

- name VA 0x14157591a (RVA 0x157591a), len 14
- description VA 0x141575898 (RVA 0x1575898), len 130
- builder 0x1402ef270; install 0x140364c20; vtable 0x14157bc68; thunk 0x140355c60; body 0x1402dcaa0 (1109 B)

Thunk (45 B, dispatch entry):

```
00355c60  56                         push rsi
00355c61  4881ece0000000             sub rsp, 0xe0
00355c68  488d742420                 lea rsi, [rsp + 0x20]
00355c6d  41b8c0000000               mov r8d, 0xc0
00355c73  4889f1                     mov rcx, rsi
00355c76  e87596b100                 call 0x140e6f2f0
00355c7b  4889f1                     mov rcx, rsi
00355c7e  e81d6ef8ff                 call 0x1402dcaa0
00355c83  90                         nop
00355c84  4881c4e0000000             add rsp, 0xe0
00355c8b  5e                         pop rsi
00355c8c  c3                         ret
```

Body first 256 B (0x1402dcaa0):

```
002dcaa0  55                         push rbp
002dcaa1  4157                       push r15
002dcaa3  4156                       push r14
002dcaa5  4155                       push r13
002dcaa7  4154                       push r12
002dcaa9  56                         push rsi
002dcaaa  57                         push rdi
002dcaab  53                         push rbx
002dcaac  4881ec98010000             sub rsp, 0x198
002dcab3  488dac2480000000           lea rbp, [rsp + 0x80]
002dcabb  48c78510010000feffffff     mov qword ptr [rbp + 0x110], 0xfffffffffffffffe
002dcac6  4889ca                     mov rdx, rcx
002dcac9  488d4dd0                   lea rcx, [rbp - 0x30]
002dcacd  48899508010000             mov qword ptr [rbp + 0x108], rdx
002dcad4  e8c78de7ff                 call 0x1401558a0
002dcad9  48b80100000000000080       movabs rax, 0x8000000000000001
002dcae3  483945d0                   cmp qword ptr [rbp - 0x30], rax
002dcae7  7541                       jne 0x1402dcb2a
002dcae9  488b45d8                   mov rax, qword ptr [rbp - 0x28]
002dcaed  48894510                   mov qword ptr [rbp + 0x10], rax
002dcaf1  4c8b75e0                   mov r14, qword ptr [rbp - 0x20]
002dcaf5  488b7de8                   mov rdi, qword ptr [rbp - 0x18]
002dcaf9  488b75f0                   mov rsi, qword ptr [rbp - 0x10]
002dcafd  488b4df8                   mov rcx, qword ptr [rbp - 8]
002dcb01  488b8508010000             mov rax, qword ptr [rbp + 0x108]
002dcb08  488b80b8000000             mov rax, qword ptr [rax + 0xb8]
002dcb0f  4c8b28                     mov r13, qword ptr [rax]
002dcb12  4889f0                     mov rax, rsi
002dcb15  48f7d8                     neg rax
002dcb18  48894d18                   mov qword ptr [rbp + 0x18], rcx
002dcb1c  0f8196000000               jno 0x1402dcbb8
002dcb22  4531ff                     xor r15d, r15d
002dcb25  e99d000000                 jmp 0x1402dcbc7
002dcb2a  0f1045d0                   movups xmm0, xmmword ptr [rbp - 0x30]
002dcb2e  0f104de0                   movups xmm1, xmmword ptr [rbp - 0x20]
002dcb32  0f1055f0                   movups xmm2, xmmword ptr [rbp - 0x10]
002dcb36  0f105d00                   movups xmm3, xmmword ptr [rbp]
002dcb3a  0f119dd8000000             movups xmmword ptr [rbp + 0xd8], xmm3
002dcb41  0f1195c8000000             movups xmmword ptr [rbp + 0xc8], xmm2
002dcb48  0f118db8000000             movups xmmword ptr [rbp + 0xb8], xmm1
002dcb4f  0f1185a8000000             movups xmmword ptr [rbp + 0xa8], xmm0
002dcb56  48c785a000000002000000     mov qword ptr [rbp + 0xa0], 2
002dcb61  e85a45d2ff                 call 0x1400010c0
002dcb66  b960000000                 mov ecx, 0x60
002dcb6b  ba08000000                 mov edx, 8
002dcb70  e80b45d2ff                 call 0x140001080
002dcb75  4885c0                     test rax, rax
002dcb78  0f8455030000               je 0x1402dced3
002dcb7e  4889c6                     mov rsi, rax
002dcb81  0f1085f0000000             movups xmm0, xmmword ptr [rbp + 0xf0]
002dcb88  0f114050                   movups xmmword ptr [rax + 0x50], xmm0
002dcb8c  0f1085e0000000             movups xmm0, xmmword ptr [rbp + 0xe0]
002dcb93  0f114040                   movups xmmword ptr [rax + 0x40], xmm0
002dcb97  0f1085a0000000             movups xmm0, xmmword ptr [rbp + 0xa0]
```

### 2.4 `read_console`

- name VA 0x1415756fa (RVA 0x15756fa), len 12
- description VA 0x141575670 (RVA 0x1575670), len 138
- builder 0x1402eefc0; install 0x140364900; vtable 0x14157bc38; thunk 0x140355c30; body 0x1402dd300 (501 B)

Thunk (45 B, dispatch entry):

```
00355c30  56                         push rsi
00355c31  4881ece0000000             sub rsp, 0xe0
00355c38  488d742420                 lea rsi, [rsp + 0x20]
00355c3d  41b8c0000000               mov r8d, 0xc0
00355c43  4889f1                     mov rcx, rsi
00355c46  e8a596b100                 call 0x140e6f2f0
00355c4b  4889f1                     mov rcx, rsi
00355c4e  e8ad76f8ff                 call 0x1402dd300
00355c53  90                         nop
00355c54  4881c4e0000000             add rsp, 0xe0
00355c5b  5e                         pop rsi
00355c5c  c3                         ret
```

Body first 256 B (0x1402dd300):

```
002dd300  55                         push rbp
002dd301  56                         push rsi
002dd302  57                         push rdi
002dd303  53                         push rbx
002dd304  4881ec18020000             sub rsp, 0x218
002dd30b  488dac2480000000           lea rbp, [rsp + 0x80]
002dd313  48c78590010000feffffff     mov qword ptr [rbp + 0x190], 0xfffffffffffffffe
002dd31e  4889ca                     mov rdx, rcx
002dd321  488d8d40010000             lea rcx, [rbp + 0x140]
002dd328  48899588010000             mov qword ptr [rbp + 0x188], rdx
002dd32f  e81c88e7ff                 call 0x140155b50
002dd334  488b8540010000             mov rax, qword ptr [rbp + 0x140]
002dd33b  4883f802                   cmp rax, 2
002dd33f  0f8590000000               jne 0x1402dd3d5
002dd345  488d8548010000             lea rax, [rbp + 0x148]
002dd34c  0f1000                     movups xmm0, xmmword ptr [rax]
002dd34f  0f104810                   movups xmm1, xmmword ptr [rax + 0x10]
002dd353  0f105020                   movups xmm2, xmmword ptr [rax + 0x20]
002dd357  0f105830                   movups xmm3, xmmword ptr [rax + 0x30]
002dd35b  0f115dd8                   movups xmmword ptr [rbp - 0x28], xmm3
002dd35f  0f1155c8                   movups xmmword ptr [rbp - 0x38], xmm2
002dd363  0f114db8                   movups xmmword ptr [rbp - 0x48], xmm1
002dd367  0f1145a8                   movups xmmword ptr [rbp - 0x58], xmm0
002dd36b  48c745a002000000           mov qword ptr [rbp - 0x60], 2
002dd373  e8483dd2ff                 call 0x1400010c0
002dd378  b960000000                 mov ecx, 0x60
002dd37d  ba08000000                 mov edx, 8
002dd382  e8f93cd2ff                 call 0x140001080
002dd387  4885c0                     test rax, rax
002dd38a  488b9d88010000             mov rbx, qword ptr [rbp + 0x188]
002dd391  0f842b010000               je 0x1402dd4c2
002dd397  4889c6                     mov rsi, rax
002dd39a  0f1045f0                   movups xmm0, xmmword ptr [rbp - 0x10]
002dd39e  0f114050                   movups xmmword ptr [rax + 0x50], xmm0
002dd3a2  0f1045e0                   movups xmm0, xmmword ptr [rbp - 0x20]
002dd3a6  0f114040                   movups xmmword ptr [rax + 0x40], xmm0
002dd3aa  0f1045a0                   movups xmm0, xmmword ptr [rbp - 0x60]
002dd3ae  0f104db0                   movups xmm1, xmmword ptr [rbp - 0x50]
002dd3b2  0f1055c0                   movups xmm2, xmmword ptr [rbp - 0x40]
002dd3b6  0f105dd0                   movups xmm3, xmmword ptr [rbp - 0x30]
002dd3ba  0f115830                   movups xmmword ptr [rax + 0x30], xmm3
002dd3be  0f115020                   movups xmmword ptr [rax + 0x20], xmm2
002dd3c2  0f114810                   movups xmmword ptr [rax + 0x10], xmm1
002dd3c6  0f1100                     movups xmmword ptr [rax], xmm0
002dd3c9  488d3de0752901             lea rdi, [rip + 0x12975e0]
002dd3d0  e9d3000000                 jmp 0x1402dd4a8
002dd3d5  488b8d68010000             mov rcx, qword ptr [rbp + 0x168]
002dd3dc  488b9580010000             mov rdx, qword ptr [rbp + 0x180]
002dd3e3  488955e0                   mov qword ptr [rbp - 0x20], rdx
002dd3e7  0f108570010000             movups xmm0, xmmword ptr [rbp + 0x170]
002dd3ee  0f1145d0                   movups xmmword ptr [rbp - 0x30], xmm0
002dd3f2  488b9d88010000             mov rbx, qword ptr [rbp + 0x188]
002dd3f9  488b93b8000000             mov rdx, qword ptr [rbx + 0xb8]
```

### 2.5 `clear_console`

- name VA 0x141575843 (RVA 0x1575843), len 13
- description VA 0x141575793 (RVA 0x1575793), len 176
- builder 0x1402ef130; install 0x1403645e0; vtable 0x14157bcf8; thunk 0x140355bb0; body 0x1402dc770 (366 B)

Thunk (45 B, dispatch entry):

```
00355bb0  56                         push rsi
00355bb1  4881ece0000000             sub rsp, 0xe0
00355bb8  488d742420                 lea rsi, [rsp + 0x20]
00355bbd  41b8c0000000               mov r8d, 0xc0
00355bc3  4889f1                     mov rcx, rsi
00355bc6  e82597b100                 call 0x140e6f2f0
00355bcb  4889f1                     mov rcx, rsi
00355bce  e89d6bf8ff                 call 0x1402dc770
00355bd3  90                         nop
00355bd4  4881c4e0000000             add rsp, 0xe0
00355bdb  5e                         pop rsi
00355bdc  c3                         ret
```

Body first 256 B (0x1402dc770):

```
002dc770  55                         push rbp
002dc771  56                         push rsi
002dc772  57                         push rdi
002dc773  4881ecf0000000             sub rsp, 0xf0
002dc77a  488dac2480000000           lea rbp, [rsp + 0x80]
002dc782  48c74568feffffff           mov qword ptr [rbp + 0x68], 0xfffffffffffffffe
002dc78a  48894d60                   mov qword ptr [rbp + 0x60], rcx
002dc78e  488b81b8000000             mov rax, qword ptr [rcx + 0xb8]
002dc795  488b30                     mov rsi, qword ptr [rax]
002dc798  488b7808                   mov rdi, qword ptr [rax + 8]
002dc79c  488d4e10                   lea rcx, [rsi + 0x10]
002dc7a0  e81b20d3ff                 call 0x14000e7c0
002dc7a5  488b4f10                   mov rcx, qword ptr [rdi + 0x10]
002dc7a9  488b4718                   mov rax, qword ptr [rdi + 0x18]
002dc7ad  488d15dc8b2901             lea rdx, [rip + 0x1298bdc]
002dc7b4  488955a0                   mov qword ptr [rbp - 0x60], rdx
002dc7b8  48c745a80d000000           mov qword ptr [rbp - 0x58], 0xd
002dc7c0  4c8d4db0                   lea r9, [rbp - 0x50]
002dc7c4  c645b000                   mov byte ptr [rbp - 0x50], 0
002dc7c8  41b80d000000               mov r8d, 0xd
002dc7ce  ff5028                     call qword ptr [rax + 0x28]
002dc7d1  488bb6d8000000             mov rsi, qword ptr [rsi + 0xd8]
002dc7d8  e8e348d2ff                 call 0x1400010c0
002dc7dd  b910000000                 mov ecx, 0x10
002dc7e2  ba01000000                 mov edx, 1
002dc7e7  e89448d2ff                 call 0x140001080
002dc7ec  4885c0                     test rax, rax
002dc7ef  0f84d8000000               je 0x1402dc8cd
002dc7f5  0f1005a18b2901             movups xmm0, xmmword ptr [rip + 0x1298ba1]
002dc7fc  0f1100                     movups xmmword ptr [rax], xmm0
002dc7ff  48c7450010000000           mov qword ptr [rbp], 0x10
002dc807  48894508                   mov qword ptr [rbp + 8], rax
002dc80b  48c7451010000000           mov qword ptr [rbp + 0x10], 0x10
002dc813  48897518                   mov qword ptr [rbp + 0x18], rsi
002dc817  488d4da0                   lea rcx, [rbp - 0x60]
002dc81b  4889ea                     mov rdx, rbp
002dc81e  e85df5e2ff                 call 0x14010bd80
002dc823  0f1045a0                   movups xmm0, xmmword ptr [rbp - 0x60]
002dc827  0f104db0                   movups xmm1, xmmword ptr [rbp - 0x50]
002dc82b  0f1055c0                   movups xmm2, xmmword ptr [rbp - 0x40]
002dc82f  0f105dd0                   movups xmm3, xmmword ptr [rbp - 0x30]
002dc833  0f294500                   movaps xmmword ptr [rbp], xmm0
002dc837  0f294d10                   movaps xmmword ptr [rbp + 0x10], xmm1
002dc83b  0f295520                   movaps xmmword ptr [rbp + 0x20], xmm2
002dc83f  0f295d30                   movaps xmmword ptr [rbp + 0x30], xmm3
002dc843  0f1045e0                   movups xmm0, xmmword ptr [rbp - 0x20]
002dc847  0f294540                   movaps xmmword ptr [rbp + 0x40], xmm0
002dc84b  0f1045f0                   movups xmm0, xmmword ptr [rbp - 0x10]
002dc84f  0f294550                   movaps xmmword ptr [rbp + 0x50], xmm0
002dc853  e86848d2ff                 call 0x1400010c0
002dc858  b960000000                 mov ecx, 0x60
002dc85d  ba08000000                 mov edx, 8
002dc862  e81948d2ff                 call 0x140001080
002dc867  4885c0                     test rax, rax
002dc86a  7450                       je 0x1402dc8bc
002dc86c  0f284550                   movaps xmm0, xmmword ptr [rbp + 0x50]
```

## 3. dyn-Fn vtables (`.rdata`, absolute qwords)

Layout: `[drop, size=0, align=1, call, call_mut, call_once]`, a ZST closure with three identical thunk slots. Verified by a qword dump of RVA 0x157BC38..0x157BD18.

| vtable VA | thunk | installed by |
|---|---|---|
| 0x14157bc98 | 0x140354d50 | 0x140364770 (tabs) |
| 0x14157bcc8 | 0x140355990 | 0x140364a90 (list_clients) |
| 0x14157bc68 | 0x140355c60 | 0x140364c20 (execute_script) |
| 0x14157bc38 | 0x140355c30 | 0x140364900 (read_console) |
| 0x14157bcf8 | 0x140355bb0 | 0x1403645e0 (clear_console) |

## 4. execute_script deep dive (partial)

- Body 0x1402dcaa0 (1109 B). Prologue calls `0x1401558a0` on the args (ctx at `[rcx+0xb8]`), then branches on the `0x8000000000000001` niche (Ok/Err). Ok path reads the route/ctx pointer at `[ctx+0xb8]`. Field-level decode not done.
- Literals this body references: `the selected client` / `all connected clients` (RVA 0x15753AD..0x15753D5). These match the description `A connected PID, or \`all\``, schema builder 0x2F5500 (literal RVA 0x157604C).
- Output: `ExecuteScriptOutput` type literal (RVA 0x15759A8) and `targets` (RVA 0x1575B22). Output-schema validator 0xE75920 uses `Invalid output schema for Result<Json<` (RVA 0x157554C).
- Not verified: how `source` reaches the Luau runtime, target-tab selection (pid vs current), per-tool permission gate. Needs callee walk from 0x2DCAA0.

## 5. rmcp crate version

- `rmcp-2.2.0` in `.rdata` path strings (`...\rmcp-2.2.0\src\handler\server\tool.rs`, `...\service\server.rs`, `...\transport\streamable_http_server\tower.rs`). First hit file offset 0x148717c, RVA 0x148897c, VA 0x14148897c.

## 6. Corrections to prior notes

- R3-8 VAs 0x1402eee80, 0x1402eefc0, 0x1402ef270 are the list_clients, read_console and execute_script route builders. They are not handlers.
- R4-10 `clear_console` description VA 0x141573f93 is not a string (the bytes are a pointer table). The real description is VA 0x141575793, len 0xb0 (176 B, matches R4-10's length).

## 7. Open

- tabs body 0x2DD040 does not reference the tabs error literals directly. Those are in 0x2EF3E0 (5565 B, no direct caller). Link not traced.
- rmcp `tools/call` -> route lookup path not located.
- execute_script injection path and target-tab selection not traced.

