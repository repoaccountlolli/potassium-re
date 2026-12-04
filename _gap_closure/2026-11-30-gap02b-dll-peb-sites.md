# gap-02b: PEB-walk sites in Potassium.dll (gs:[0x60] / gs:[0x30] classification and unlink verdict)

Date: 2026-11-30. Scope: `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll`, SHA256 `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233`, 10,548,736 B.
Method: python 3 (`-I`), pefile 2024.8.26, capstone 5.0.7. No REA. Every offset below is read from the file bytes in this session. Field names of the NT structures (PEB, PEB_LDR_DATA, LDR_DATA_TABLE_ENTRY, RTL_USER_PROCESS_PARAMETERS, TEB, IMAGE_EXPORT_DIRECTORY) are public layout, not re-verified against a local ntdll in this session; the labels are marked where used. Scripts: `C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\` (`peb_scan.py`, `peb_procs.py`, `peb_chain.py`, `peb_ppfield.py`, `peb_stores.py`, `peb_overlap.py`).

## 0. Headline

- Prior Gap-2 count of 18 `gs:[0x60]` sites is wrong. Real count: **46** (36 `mov rax, gs:[0x60]` exact bytes `65 48 8b 04 25 60 00 00 00`, 10 `mov rcx, gs:[0x60]`). The 18 came from REA mis-bindings (per gap02 verdict file).
- Additional PEB access via TEB: **21** `gs:[0x30]` sites (TEB self, then `[TEB+0x60]` = PEB). 19 of them go on to `PEB+0x20` (ProcessParameters, label per public layout). 2 read TEB fields directly.
- **Verdict: Potassium.dll does not unlink itself from any of the three LDR lists, does not zero DllBase, does not clear BaseDllName or FullDllName, and does not hide its name or image base.** Evidence in sections 3 to 5. Caveat in section 6.
- The only PEB-derived writes in the DLL are to `PEB->ProcessParameters+0x10` (save, zero, restore around calls). 19 sites.
- The user-supplied 14-byte literal `48 8B 01 48 8B 51 08 48 89 02 48 89 48 08` has **0 hits** in the file.

## 1. Method, exactly as run

1. `.text` is the only executable section (RVA `0x1000`, VirtualSize `0x3e9c41`, ImageBase `0x180000000`). `.pdata` yields 11,147 RUNTIME_FUNCTION entries; every site below was enclosed by one of them (pdata begin reported).
2. Regex over all exec-section bytes: `65 [48|4c] 8b {04,0c,14,1c,24,2c,34,3c} 25 60 00 00 00` (mod=00, rm=SIB, base=none, disp32 0x60). Same regex with `0x30` for TEB sites. First instruction of every hit decodes to the `gs:[...]` load, so each hit is on an instruction boundary (checked by disassembling from the hit).
3. Pointer chain per site (`peb_chain.py`): follow `mov R, [S+disp]` from the gs load, tracking the destination register.
4. Access pattern on the PP pointer for the 19 `gs:[0x30]`->`PEB+0x20` sites (`peb_ppfield.py`).
5. Whole-function store sweep over all 11,147 pdata functions (`peb_stores.py`): stores into LDR-entry-type displacements, and the reg-agnostic RemoveEntryList shape (load `[B+0]`, load `[B+8]`, then store `[X+8]<-Y` and `[Y+0]<-X` within 16 insns).
6. Overlap check (`peb_overlap.py`): is any unlink-shape function, or any store at `+0x30/+0x48/+0x58/+0x5A`, inside a PEB-reading function or a direct callee of one.

## 2. Site counts

| Kind | Sites | Notes |
|---|---|---|
| `gs:[0x60]` (PEB direct) | 46 | all read `PEB+0x18` (Ldr) then `+0x10` (InLoadOrderModuleList head) then the first entry's `+0x30` (DllBase). 36 `mov rax`, 10 `mov rcx`. |
| `gs:[0x30]` (TEB self, then field) | 21 | 19 reach `PEB(+0x60)->PP(+0x20)`; 1 reads `TEB+0x40`; 1 reads `TEB+0x08`. |
| Total PEB/TEB-touching sites | 67 | |

Classification counts:

| Class | Count |
|---|---|
| gs:[0x60] walk: Ldr -> DllBase(+0x30) -> PE export parse, read-only | 46 |
| gs:[0x30] PP+0x10 save-then-zero | 1 |
| gs:[0x30] PP+0x10 zero-store | 6 |
| gs:[0x30] PP+0x10 set-from-register | 12 |
| gs:[0x30] TEB+0x40 read (not PEB) | 1 |
| gs:[0x30] TEB+0x08 read + CAS (not PEB) | 1 |

Shared enclosing functions (pdata begin VA):

| Function | gs:[0x60] | gs:[0x30] | gs:[0x30] classes |
|---|---|---|---|
| 0x18022b681 | 1 | 0 | - |
| 0x18022b744 | 1 | 0 | - |
| 0x18022d332 | 1 | 0 | - |
| 0x18022d44b | 1 | 0 | - |
| 0x18022d65c | 1 | 0 | - |
| 0x18022d714 | 1 | 0 | - |
| 0x18022d7dc | 1 | 0 | - |
| 0x18022d912 | 1 | 0 | - |
| 0x18022d9c5 | 1 | 0 | - |
| 0x18022da95 | 1 | 0 | - |
| 0x1802357ce | 1 | 0 | - |
| 0x18023caa6 | 1 | 0 | - |
| 0x18023d369 | 1 | 0 | - |
| 0x18023d41a | 1 | 0 | - |
| 0x18023d4dc | 1 | 0 | - |
| 0x18023d5b1 | 1 | 0 | - |
| 0x18023d687 | 1 | 0 | - |
| 0x1802434b7 | 1 | 0 | - |
| 0x18024356a | 1 | 0 | - |
| 0x180244053 | 1 | 0 | - |
| 0x18027de3a | 1 | 0 | - |
| 0x18027df72 | 1 | 0 | - |
| 0x18027e06b | 1 | 0 | - |
| 0x18027ea71 | 1 | 0 | - |
| 0x18027eb3b | 1 | 0 | - |
| 0x18027ebf2 | 1 | 0 | - |
| 0x18027eca5 | 1 | 0 | - |
| 0x18027ed72 | 1 | 0 | - |
| 0x18027ee2d | 1 | 0 | - |
| 0x18027eed8 | 1 | 0 | - |
| 0x18027ef8f | 1 | 0 | - |
| 0x18027f035 | 1 | 0 | - |
| 0x18027f26e | 1 | 0 | - |
| 0x18027f361 | 1 | 0 | - |
| 0x18027f4d5 | 1 | 0 | - |
| 0x18027f58f | 1 | 0 | - |
| 0x18027f64d | 1 | 0 | - |
| 0x18027f6f5 | 1 | 0 | - |
| 0x18027f7b4 | 1 | 0 | - |
| 0x18027f872 | 1 | 0 | - |
| 0x18027fa1f | 1 | 0 | - |
| 0x18027faca | 1 | 0 | - |
| 0x18027fb75 | 1 | 0 | - |
| 0x18029e4fb | 1 | 0 | - |
| 0x1802c760a | 1 | 0 | - |
| 0x1802c76c8 | 1 | 0 | - |
| 0x180219890 | 0 | 1 | TEB+0x40 read (not PEB) |
| 0x18022d300 | 0 | 1 | PP+0x10 save-then-zero |
| 0x18022d8d0 | 0 | 1 | PP+0x10 set-from-register |
| 0x18022d8f2 | 0 | 1 | PP+0x10 zero-store |
| 0x18023c760 | 0 | 3 | PP+0x10 set-from-register |
| 0x18023ca5d | 0 | 1 | PP+0x10 set-from-register |
| 0x18023ca8b | 0 | 1 | PP+0x10 zero-store |
| 0x18023cba0 | 0 | 3 | PP+0x10 set-from-register |
| 0x18023ce80 | 0 | 2 | PP+0x10 set-from-register, PP+0x10 zero-store |
| 0x18023d010 | 0 | 2 | PP+0x10 set-from-register, PP+0x10 zero-store |
| 0x18023d1a0 | 0 | 2 | PP+0x10 set-from-register, PP+0x10 zero-store |
| 0x18023d330 | 0 | 2 | PP+0x10 set-from-register, PP+0x10 zero-store |
| 0x1803d65e0 | 0 | 1 | TEB+0x08 read + CAS (not PEB) |

## 3. Per-site table (all 67)

64-byte disasm = the 64 bytes starting at the site, decoded by capstone, instructions joined by ` ; `. Full per-site JSON is in `peb_scan.json`.

### 3a. gs:[0x60] sites (46)

| # | VA | Enclosing fn | Classification | 64-byte disasm |
|---|---|---|---|---|
| 0 | 0x18022b681 | 0x18022a890 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rax, qword ptr gs:[0x60] ; mov rax, qword ptr [rax + 0x18] ; mov rax, qword ptr [rax + 0x10] ; nop dword ptr [rax] ; nop word ptr [rax + rax] ; mov r11, qword ptr [rax + 0x30] ; movsxd rcx, dword ptr [r11 + 0x3c] ; mov edx, dword ptr [r11 + rcx + 0x88] ; lea rsi, [rdx + r11] ; test edx, edx ; je 0x18022b717 ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x18022b717 |
| 1 | 0x18022b744 | 0x18022a890 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rax, qword ptr gs:[0x60] ; mov rax, qword ptr [rax + 0x18] ; mov rax, qword ptr [rax + 0x10] ; nop word ptr [rax + rax] ; mov r11, qword ptr [rax + 0x30] ; movsxd rcx, dword ptr [r11 + 0x3c] ; mov edx, dword ptr [r11 + rcx + 0x88] ; lea rsi, [rdx + r11] ; test edx, edx ; je 0x18022b7d7 ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x18022b7d7 ; mov edi, dword ptr [rsi + 0x20] |
| 2 | 0x18022d332 | 0x18022d300 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rax, qword ptr gs:[0x60] ; mov rax, qword ptr [rax + 0x18] ; mov rax, qword ptr [rax + 0x10] ; nop dword ptr [rax] ; nop word ptr [rax + rax] ; mov r11, qword ptr [rax + 0x30] ; movsxd rcx, dword ptr [r11 + 0x3c] ; mov edx, dword ptr [r11 + rcx + 0x88] ; lea rsi, [rdx + r11] ; test edx, edx ; je 0x18022d3c7 ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x18022d3c7 |
| 3 | 0x18022d44b | 0x18022d300 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rax, qword ptr gs:[0x60] ; mov rax, qword ptr [rax + 0x18] ; mov rax, qword ptr [rax + 0x10] ; nop dword ptr [rax] ; mov r11, qword ptr [rax + 0x30] ; movsxd rcx, dword ptr [r11 + 0x3c] ; mov edx, dword ptr [r11 + rcx + 0x88] ; lea rsi, [rdx + r11] ; test edx, edx ; je 0x18022d4d7 ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x18022d4d7 ; mov edi, dword ptr [rsi + 0x20] ; add rdi, r11 |
| 4 | 0x18022d65c | 0x18022d300 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rax, qword ptr gs:[0x60] ; mov rax, qword ptr [rax + 0x18] ; mov rax, qword ptr [rax + 0x10] ; nop dword ptr [rax] ; mov r11, qword ptr [rax + 0x30] ; movsxd rcx, dword ptr [r11 + 0x3c] ; mov edx, dword ptr [r11 + rcx + 0x88] ; lea rsi, [rdx + r11] ; test edx, edx ; je 0x18022d6e7 ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x18022d6e7 ; mov edi, dword ptr [rsi + 0x20] ; add rdi, r11 |
| 5 | 0x18022d714 | 0x18022d300 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rcx, qword ptr gs:[0x60] ; mov rcx, qword ptr [rcx + 0x18] ; mov rcx, qword ptr [rcx + 0x10] ; nop word ptr [rax + rax] ; mov r11, qword ptr [rcx + 0x30] ; movsxd rdx, dword ptr [r11 + 0x3c] ; mov eax, dword ptr [r11 + rdx + 0x88] ; lea rsi, [rax + r11] ; test eax, eax ; je 0x18022d7a7 ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x18022d7a7 ; mov edi, dword ptr [rsi + 0x20] |
| 6 | 0x18022d7dc | 0x18022d300 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rax, qword ptr gs:[0x60] ; mov rax, qword ptr [rax + 0x18] ; mov rax, qword ptr [rax + 0x10] ; nop dword ptr [rax] ; mov r11, qword ptr [rax + 0x30] ; movsxd rcx, dword ptr [r11 + 0x3c] ; mov edx, dword ptr [r11 + rcx + 0x88] ; lea rsi, [rdx + r11] ; test edx, edx ; je 0x18022d867 ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x18022d867 ; mov edi, dword ptr [rsi + 0x20] ; add rdi, r11 |
| 7 | 0x18022d912 | 0x18022d8f2 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rax, qword ptr gs:[0x60] ; mov rax, qword ptr [rax + 0x18] ; mov rax, qword ptr [rax + 0x10] ; nop dword ptr [rax] ; nop word ptr [rax + rax] ; mov r11, qword ptr [rax + 0x30] ; movsxd rcx, dword ptr [r11 + 0x3c] ; mov edx, dword ptr [r11 + rcx + 0x88] ; lea rsi, [rdx + r11] ; test edx, edx ; je 0x18022d9a7 ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x18022d9a7 |
| 8 | 0x18022d9c5 | 0x18022d8f2 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rcx, qword ptr gs:[0x60] ; mov rbp, rax ; mov rcx, qword ptr [rcx + 0x18] ; mov rcx, qword ptr [rcx + 0x10] ; nop dword ptr [rax] ; mov r11, qword ptr [rcx + 0x30] ; movsxd rdx, dword ptr [r11 + 0x3c] ; mov r8d, dword ptr [r11 + rdx + 0x88] ; lea rsi, [r8 + r11] ; test r8d, r8d ; je 0x18022da59 ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x18022da59 ; mov edi, dword ptr [rsi + 0x20] |
| 9 | 0x18022da95 | 0x18022d8f2 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rax, qword ptr gs:[0x60] ; mov rax, qword ptr [rax + 0x18] ; mov rax, qword ptr [rax + 0x10] ; nop word ptr [rax + rax] ; mov r11, qword ptr [rax + 0x30] ; movsxd rcx, dword ptr [r11 + 0x3c] ; mov edx, dword ptr [r11 + rcx + 0x88] ; lea rsi, [rdx + r11] ; test edx, edx ; je 0x18022db29 ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x18022db29 ; mov edi, dword ptr [rsi + 0x20] |
| 10 | 0x1802357ce | 0x180235330 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rax, qword ptr gs:[0x60] ; mov rax, qword ptr [rax + 0x18] ; mov rax, qword ptr [rax + 0x10] ; nop ; mov r11, qword ptr [rax + 0x30] ; movsxd rcx, dword ptr [r11 + 0x3c] ; mov edx, dword ptr [r11 + rcx + 0x88] ; lea r14, [rdx + r11] ; test edx, edx ; je 0x180235857 ; mov r10d, dword ptr [r14 + 0x18] ; test r10d, r10d ; je 0x180235857 ; mov edi, dword ptr [r14 + 0x20] ; add rdi, r11 |
| 11 | 0x18023caa6 | 0x18023ca8b | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rax, qword ptr gs:[0x60] ; mov rax, qword ptr [rax + 0x18] ; mov rax, qword ptr [rax + 0x10] ; nop word ptr [rax + rax] ; mov r11, qword ptr [rax + 0x30] ; movsxd rcx, dword ptr [r11 + 0x3c] ; mov edx, dword ptr [r11 + rcx + 0x88] ; lea rsi, [rdx + r11] ; test edx, edx ; je 0x18023cb39 ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x18023cb39 ; mov edi, dword ptr [rsi + 0x20] |
| 12 | 0x18023d369 | 0x18023d330 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rax, qword ptr gs:[0x60] ; mov rax, qword ptr [rax + 0x18] ; mov rax, qword ptr [rax + 0x10] ; nop word ptr [rax + rax] ; mov r11, qword ptr [rax + 0x30] ; movsxd rcx, dword ptr [r11 + 0x3c] ; mov edx, dword ptr [r11 + rcx + 0x88] ; lea rsi, [rdx + r11] ; test edx, edx ; je 0x18023d3f7 ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x18023d3f7 ; mov edi, dword ptr [rsi + 0x20] ; add rdi, r11 |
| 13 | 0x18023d41a | 0x18023d330 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rcx, qword ptr gs:[0x60] ; mov r14, rax ; mov rcx, qword ptr [rcx + 0x18] ; mov rcx, qword ptr [rcx + 0x10] ; nop ; mov r11, qword ptr [rcx + 0x30] ; movsxd rdx, dword ptr [r11 + 0x3c] ; mov r8d, dword ptr [r11 + rdx + 0x88] ; lea rsi, [r8 + r11] ; test r8d, r8d ; je 0x18023d4a7 ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x18023d4a7 ; mov edi, dword ptr [rsi + 0x20] ; add rdi, r11 |
| 14 | 0x18023d4dc | 0x18023d330 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rax, qword ptr gs:[0x60] ; mov rax, qword ptr [rax + 0x18] ; mov rax, qword ptr [rax + 0x10] ; nop dword ptr [rax] ; mov r11, qword ptr [rax + 0x30] ; movsxd rcx, dword ptr [r11 + 0x3c] ; mov edx, dword ptr [r11 + rcx + 0x88] ; lea rsi, [rdx + r11] ; test edx, edx ; je 0x18023d567 ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x18023d567 ; mov edi, dword ptr [rsi + 0x20] ; add rdi, r11 |
| 15 | 0x18023d5b1 | 0x18023d330 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rax, qword ptr gs:[0x60] ; mov rax, qword ptr [rax + 0x18] ; mov rax, qword ptr [rax + 0x10] ; nop dword ptr [rax] ; nop word ptr [rax + rax] ; mov r11, qword ptr [rax + 0x30] ; movsxd rcx, dword ptr [r11 + 0x3c] ; mov edx, dword ptr [r11 + rcx + 0x88] ; lea rsi, [rdx + r11] ; test edx, edx ; je 0x18023d647 ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x18023d647 |
| 16 | 0x18023d687 | 0x18023d330 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rax, qword ptr gs:[0x60] ; mov rax, qword ptr [rax + 0x18] ; mov rax, qword ptr [rax + 0x10] ; nop dword ptr [rax + rax] ; mov r11, qword ptr [rax + 0x30] ; movsxd rcx, dword ptr [r11 + 0x3c] ; mov edx, dword ptr [r11 + rcx + 0x88] ; lea rsi, [rdx + r11] ; test edx, edx ; je 0x18023d717 ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x18023d717 ; mov edi, dword ptr [rsi + 0x20] ; add rdi, r11 |
| 17 | 0x1802434b7 | 0x180243450 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rax, qword ptr gs:[0x60] ; mov rax, qword ptr [rax + 0x18] ; mov rax, qword ptr [rax + 0x10] ; nop dword ptr [rax + rax] ; mov r11, qword ptr [rax + 0x30] ; movsxd rcx, dword ptr [r11 + 0x3c] ; mov edx, dword ptr [r11 + rcx + 0x88] ; test edx, edx ; je 0x180243549 ; lea rsi, [r11 + rdx] ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x180243549 ; mov edi, dword ptr [rsi + 0x20] ; add rdi, r11 |
| 18 | 0x18024356a | 0x180243450 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rcx, qword ptr gs:[0x60] ; mov rcx, qword ptr [rcx + 0x18] ; mov rcx, qword ptr [rcx + 0x10] ; nop dword ptr [rax + rax] ; mov r11, qword ptr [rcx + 0x30] ; movsxd rdx, dword ptr [r11 + 0x3c] ; mov r8d, dword ptr [r11 + rdx + 0x88] ; test r8d, r8d ; je 0x1802435f9 ; lea rsi, [r11 + r8] ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x1802435f9 ; mov edi, dword ptr [rsi + 0x20] ; add rdi, r11 |
| 19 | 0x180244053 | 0x180243f90 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rax, qword ptr gs:[0x60] ; mov rax, qword ptr [rax + 0x18] ; mov rax, qword ptr [rax + 0x10] ; nop dword ptr [rax] ; nop dword ptr [rax + rax] ; mov r11, qword ptr [rax + 0x30] ; movsxd rcx, dword ptr [r11 + 0x3c] ; mov edx, dword ptr [r11 + rcx + 0x88] ; lea rsi, [rdx + r11] ; test edx, edx ; je 0x1802440e7 ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x1802440e7 |
| 20 | 0x18027de3a | 0x18027dd10 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rax, qword ptr gs:[0x60] ; mov rax, qword ptr [rax + 0x18] ; mov rax, qword ptr [rax + 0x10] ; nop dword ptr [rax + rax] ; mov r10, qword ptr [rax + 0x30] ; movsxd rcx, dword ptr [r10 + 0x3c] ; mov edx, dword ptr [r10 + rcx + 0x88] ; lea rsi, [rdx + r10] ; test edx, edx ; je 0x18027dec6 ; mov r9d, dword ptr [rsi + 0x18] ; test r9d, r9d ; je 0x18027dec6 ; mov ebx, dword ptr [rsi + 0x20] ; add rbx, r10 |
| 21 | 0x18027df72 | 0x18027dd10 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rax, qword ptr gs:[0x60] ; mov rax, qword ptr [rax + 0x18] ; mov rax, qword ptr [rax + 0x10] ; nop dword ptr [rax] ; nop word ptr [rax + rax] ; mov r10, qword ptr [rax + 0x30] ; movsxd rcx, dword ptr [r10 + 0x3c] ; mov edx, dword ptr [r10 + rcx + 0x88] ; lea rsi, [rdx + r10] ; test edx, edx ; je 0x18027e006 ; mov r9d, dword ptr [rsi + 0x18] ; test r9d, r9d ; je 0x18027e006 |
| 22 | 0x18027e06b | 0x18027dd10 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rax, qword ptr gs:[0x60] ; mov rax, qword ptr [rax + 0x18] ; mov rax, qword ptr [rax + 0x10] ; nop dword ptr [rax] ; mov r10, qword ptr [rax + 0x30] ; movsxd rcx, dword ptr [r10 + 0x3c] ; mov edx, dword ptr [r10 + rcx + 0x88] ; lea rsi, [rdx + r10] ; test edx, edx ; je 0x18027e0f6 ; mov r9d, dword ptr [rsi + 0x18] ; test r9d, r9d ; je 0x18027e0f6 ; mov ebx, dword ptr [rsi + 0x20] ; add rbx, r10 |
| 23 | 0x18027ea71 | 0x18027e8d0 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rax, qword ptr gs:[0x60] ; mov rax, qword ptr [rax + 0x18] ; mov rax, qword ptr [rax + 0x10] ; nop dword ptr [rax] ; nop word ptr [rax + rax] ; mov r11, qword ptr [rax + 0x30] ; movsxd rcx, dword ptr [r11 + 0x3c] ; mov edx, dword ptr [r11 + rcx + 0x88] ; lea rsi, [rdx + r11] ; test edx, edx ; je 0x18027eb07 ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x18027eb07 |
| 24 | 0x18027eb3b | 0x18027e8d0 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rax, qword ptr gs:[0x60] ; mov rax, qword ptr [rax + 0x18] ; mov rax, qword ptr [rax + 0x10] ; nop dword ptr [rax] ; mov r11, qword ptr [rax + 0x30] ; movsxd rcx, dword ptr [r11 + 0x3c] ; mov edx, dword ptr [r11 + rcx + 0x88] ; lea rsi, [rdx + r11] ; test edx, edx ; je 0x18027ebc7 ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x18027ebc7 ; mov edi, dword ptr [rsi + 0x20] ; add rdi, r11 |
| 25 | 0x18027ebf2 | 0x18027e8d0 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rcx, qword ptr gs:[0x60] ; mov rcx, qword ptr [rcx + 0x18] ; mov rcx, qword ptr [rcx + 0x10] ; nop dword ptr [rax] ; nop word ptr [rax + rax] ; mov r11, qword ptr [rcx + 0x30] ; movsxd rdx, dword ptr [r11 + 0x3c] ; mov r8d, dword ptr [r11 + rdx + 0x88] ; lea rsi, [r8 + r11] ; test r8d, r8d ; je 0x18027ec87 ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x18027ec87 |
| 26 | 0x18027eca5 | 0x18027e8d0 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rax, qword ptr gs:[0x60] ; mov rax, qword ptr [rax + 0x18] ; mov rax, qword ptr [rax + 0x10] ; nop word ptr [rax + rax] ; mov r11, qword ptr [rax + 0x30] ; movsxd rcx, dword ptr [r11 + 0x3c] ; mov edx, dword ptr [r11 + rcx + 0x88] ; lea rsi, [rdx + r11] ; test edx, edx ; je 0x18027ed37 ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x18027ed37 ; mov edi, dword ptr [rsi + 0x20] |
| 27 | 0x18027ed72 | 0x18027e8d0 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rcx, qword ptr gs:[0x60] ; mov rcx, qword ptr [rcx + 0x18] ; mov rcx, qword ptr [rcx + 0x10] ; nop dword ptr [rax] ; nop word ptr [rax + rax] ; mov r11, qword ptr [rcx + 0x30] ; movsxd rax, dword ptr [r11 + 0x3c] ; mov edx, dword ptr [r11 + rax + 0x88] ; lea rsi, [rdx + r11] ; test edx, edx ; je 0x18027ee07 ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x18027ee07 |
| 28 | 0x18027ee2d | 0x18027e8d0 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rax, qword ptr gs:[0x60] ; mov rax, qword ptr [rax + 0x18] ; mov rax, qword ptr [rax + 0x10] ; nop ; mov r11, qword ptr [rax + 0x30] ; movsxd rcx, dword ptr [r11 + 0x3c] ; mov edx, dword ptr [r11 + rcx + 0x88] ; lea rsi, [rdx + r11] ; test edx, edx ; je 0x18027eeb7 ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x18027eeb7 ; mov edi, dword ptr [rsi + 0x20] ; add rdi, r11 |
| 29 | 0x18027eed8 | 0x18027e8d0 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rax, qword ptr gs:[0x60] ; mov rax, qword ptr [rax + 0x18] ; mov rax, qword ptr [rax + 0x10] ; nop dword ptr [rax] ; mov r11, qword ptr [rax + 0x30] ; movsxd rcx, dword ptr [r11 + 0x3c] ; mov edx, dword ptr [r11 + rcx + 0x88] ; lea rsi, [rdx + r11] ; test edx, edx ; je 0x18027ef67 ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x18027ef67 ; mov edi, dword ptr [rsi + 0x20] ; add rdi, r11 |
| 30 | 0x18027ef8f | 0x18027e8d0 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rax, qword ptr gs:[0x60] ; mov rax, qword ptr [rax + 0x18] ; mov rax, qword ptr [rax + 0x10] ; mov r11, qword ptr [rax + 0x30] ; movsxd rcx, dword ptr [r11 + 0x3c] ; mov edx, dword ptr [r11 + rcx + 0x88] ; lea rsi, [rdx + r11] ; test edx, edx ; je 0x18027f017 ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x18027f017 ; mov edi, dword ptr [rsi + 0x20] ; add rdi, r11 |
| 31 | 0x18027f035 | 0x18027e8d0 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rax, qword ptr gs:[0x60] ; mov rax, qword ptr [rax + 0x18] ; mov rax, qword ptr [rax + 0x10] ; nop word ptr [rax + rax] ; mov r11, qword ptr [rax + 0x30] ; movsxd rcx, dword ptr [r11 + 0x3c] ; mov edx, dword ptr [r11 + rcx + 0x88] ; lea rsi, [rdx + r11] ; test edx, edx ; je 0x18027f0c7 ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x18027f0c7 ; mov edi, dword ptr [rsi + 0x20] |
| 32 | 0x18027f26e | 0x18027f200 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rax, qword ptr gs:[0x60] ; mov rax, qword ptr [rax + 0x18] ; mov rax, qword ptr [rax + 0x10] ; nop ; mov r11, qword ptr [rax + 0x30] ; movsxd rcx, dword ptr [r11 + 0x3c] ; mov edx, dword ptr [r11 + rcx + 0x88] ; lea rsi, [rdx + r11] ; test edx, edx ; je 0x18027f2f9 ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x18027f2f9 ; mov edi, dword ptr [rsi + 0x20] ; add rdi, r11 |
| 33 | 0x18027f361 | 0x18027f200 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rax, qword ptr gs:[0x60] ; mov rax, qword ptr [rax + 0x18] ; mov rax, qword ptr [rax + 0x10] ; nop dword ptr [rax] ; nop word ptr [rax + rax] ; mov r11, qword ptr [rax + 0x30] ; movsxd rcx, dword ptr [r11 + 0x3c] ; mov edx, dword ptr [r11 + rcx + 0x88] ; lea rsi, [rdx + r11] ; test edx, edx ; je 0x18027f3f9 ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x18027f3f9 |
| 34 | 0x18027f4d5 | 0x18027f490 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rax, qword ptr gs:[0x60] ; mov rax, qword ptr [rax + 0x18] ; mov rax, qword ptr [rax + 0x10] ; nop word ptr [rax + rax] ; mov r11, qword ptr [rax + 0x30] ; movsxd rcx, dword ptr [r11 + 0x3c] ; mov edx, dword ptr [r11 + rcx + 0x88] ; lea rsi, [rdx + r11] ; test edx, edx ; je 0x18027f567 ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x18027f567 ; mov edi, dword ptr [rsi + 0x20] |
| 35 | 0x18027f58f | 0x18027f490 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rax, qword ptr gs:[0x60] ; mov rax, qword ptr [rax + 0x18] ; mov rax, qword ptr [rax + 0x10] ; mov r11, qword ptr [rax + 0x30] ; movsxd rcx, dword ptr [r11 + 0x3c] ; mov edx, dword ptr [r11 + rcx + 0x88] ; lea rsi, [rdx + r11] ; test edx, edx ; je 0x18027f617 ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x18027f617 ; mov edi, dword ptr [rsi + 0x20] ; add rdi, r11 |
| 36 | 0x18027f64d | 0x18027f490 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rcx, qword ptr gs:[0x60] ; mov rcx, qword ptr [rcx + 0x18] ; mov rcx, qword ptr [rcx + 0x10] ; nop ; mov r11, qword ptr [rcx + 0x30] ; movsxd rax, dword ptr [r11 + 0x3c] ; mov edx, dword ptr [r11 + rax + 0x88] ; lea rsi, [rdx + r11] ; test edx, edx ; je 0x18027f6d7 ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x18027f6d7 ; mov edi, dword ptr [rsi + 0x20] ; add rdi, r11 |
| 37 | 0x18027f6f5 | 0x18027f490 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rax, qword ptr gs:[0x60] ; mov rax, qword ptr [rax + 0x18] ; mov rax, qword ptr [rax + 0x10] ; nop word ptr [rax + rax] ; mov r11, qword ptr [rax + 0x30] ; movsxd rcx, dword ptr [r11 + 0x3c] ; mov edx, dword ptr [r11 + rcx + 0x88] ; lea rsi, [rdx + r11] ; test edx, edx ; je 0x18027f787 ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x18027f787 ; mov edi, dword ptr [rsi + 0x20] |
| 38 | 0x18027f7b4 | 0x18027f490 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rcx, qword ptr gs:[0x60] ; mov rcx, qword ptr [rcx + 0x18] ; mov rcx, qword ptr [rcx + 0x10] ; nop word ptr [rax + rax] ; mov r11, qword ptr [rcx + 0x30] ; movsxd rax, dword ptr [r11 + 0x3c] ; mov edx, dword ptr [r11 + rax + 0x88] ; lea rsi, [rdx + r11] ; test edx, edx ; je 0x18027f847 ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x18027f847 ; mov edi, dword ptr [rsi + 0x20] |
| 39 | 0x18027f872 | 0x18027f490 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rax, qword ptr gs:[0x60] ; mov rax, qword ptr [rax + 0x18] ; mov rax, qword ptr [rax + 0x10] ; nop dword ptr [rax] ; nop word ptr [rax + rax] ; mov r11, qword ptr [rax + 0x30] ; movsxd rcx, dword ptr [r11 + 0x3c] ; mov edx, dword ptr [r11 + rcx + 0x88] ; lea rsi, [rdx + r11] ; test edx, edx ; je 0x18027f907 ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x18027f907 |
| 40 | 0x18027fa1f | 0x18027f490 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rcx, qword ptr gs:[0x60] ; mov rcx, qword ptr [rcx + 0x18] ; mov rcx, qword ptr [rcx + 0x10] ; mov r11, qword ptr [rcx + 0x30] ; movsxd rdx, dword ptr [r11 + 0x3c] ; mov r8d, dword ptr [r11 + rdx + 0x88] ; lea rsi, [r8 + r11] ; test r8d, r8d ; je 0x18027faa7 ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x18027faa7 ; mov edi, dword ptr [rsi + 0x20] ; add rdi, r11 |
| 41 | 0x18027faca | 0x18027f490 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rax, qword ptr gs:[0x60] ; mov rax, qword ptr [rax + 0x18] ; mov rax, qword ptr [rax + 0x10] ; nop dword ptr [rax + rax] ; mov r11, qword ptr [rax + 0x30] ; movsxd rcx, dword ptr [r11 + 0x3c] ; mov edx, dword ptr [r11 + rcx + 0x88] ; lea rsi, [rdx + r11] ; test edx, edx ; je 0x18027fb57 ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x18027fb57 ; mov edi, dword ptr [rsi + 0x20] ; add rdi, r11 |
| 42 | 0x18027fb75 | 0x18027f490 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rax, qword ptr gs:[0x60] ; mov rax, qword ptr [rax + 0x18] ; mov rax, qword ptr [rax + 0x10] ; nop word ptr [rax + rax] ; mov r11, qword ptr [rax + 0x30] ; movsxd rcx, dword ptr [r11 + 0x3c] ; mov edx, dword ptr [r11 + rcx + 0x88] ; lea rsi, [rdx + r11] ; test edx, edx ; je 0x18027fc07 ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x18027fc07 ; mov edi, dword ptr [rsi + 0x20] |
| 43 | 0x18029e4fb | 0x18029e4e0 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rax, qword ptr gs:[0x60] ; mov rax, qword ptr [rax + 0x18] ; mov rax, qword ptr [rax + 0x10] ; nop dword ptr [rax] ; mov r11, qword ptr [rax + 0x30] ; movsxd rcx, dword ptr [r11 + 0x3c] ; mov edx, dword ptr [r11 + rcx + 0x88] ; lea rsi, [rdx + r11] ; test edx, edx ; je 0x18029e587 ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x18029e587 ; mov edi, dword ptr [rsi + 0x20] ; add rdi, r11 |
| 44 | 0x1802c760a | 0x1802c7580 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rax, qword ptr gs:[0x60] ; mov rax, qword ptr [rax + 0x18] ; mov rax, qword ptr [rax + 0x10] ; nop dword ptr [rax + rax] ; mov r11, qword ptr [rax + 0x30] ; movsxd rcx, dword ptr [r11 + 0x3c] ; mov edx, dword ptr [r11 + rcx + 0x88] ; lea rsi, [rdx + r11] ; test edx, edx ; je 0x1802c7699 ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x1802c7699 ; mov edi, dword ptr [rsi + 0x20] ; add rdi, r11 |
| 45 | 0x1802c76c8 | 0x1802c7580 | walk: Ldr -> DllBase(+0x30) -> PE export parse (read-only) | mov rcx, qword ptr gs:[0x60] ; mov rcx, qword ptr [rcx + 0x18] ; mov rcx, qword ptr [rcx + 0x10] ; nop dword ptr [rax] ; mov r11, qword ptr [rcx + 0x30] ; movsxd rax, dword ptr [r11 + 0x3c] ; mov edx, dword ptr [r11 + rax + 0x88] ; lea rsi, [rdx + r11] ; test edx, edx ; je 0x1802c7759 ; mov r10d, dword ptr [rsi + 0x18] ; test r10d, r10d ; je 0x1802c7759 ; mov edi, dword ptr [rsi + 0x20] ; add rdi, r11 |

Export-parse offsets seen in every walker's first 16 instructions: `[r11+0x3c]` (e_lfanew), `[r11+rcx+0x88]` (export directory RVA), `[rsi+0x18]` (NumberOfNames), `[rsi+0x20]` (AddressOfNames). These are PE format (public spec) offsets; the read sequence matches them.

Not individually characterised: the name-compare / hash loop body after the export parse, per walker. The 46 sites are classified as walkers on the shared prefix; the loop body is not read.

### 3b. gs:[0x30] sites (21)

| # | VA | Enclosing fn | Chain | Classification | PP field access | 64-byte disasm |
|---|---|---|---|---|---|---|
| 0 | 0x18021a4c6 | 0x180219890 | TEB+0x40 | TEB+0x40 read (not PEB) | n/a | mov rax, qword ptr gs:[0x30] ; mov rbx, qword ptr [rax + 0x40] ; mov byte ptr [rbp], 0 ; xor edx, edx ; lea rcx, [rbp + 8] ; call 0x1801f6e50 ; nop ; lea rax, [rsp + 0x38] ; mov qword ptr [rsp + 0x60], rax ; movabs rax, 0xcb0a963ab0ab8f64 ; mov qword ptr [rsp + 0x30], rax ; mov rax, qword ptr [rsp + 0x30] ; mov qword ptr [rbp - 0x60], rax |
| 1 | 0x18022d88c | 0x18022d300 | PEB(gs:[0x30]->+0x60)->PP(+0x20) | PP+0x10 save-then-zero | load 0x10; store 0x10 (mov qword ptr [rdx + 0x10], 0) | mov rax, qword ptr gs:[0x30] ; mov rcx, qword ptr [rax + 0x60] ; mov rdx, qword ptr [rcx + 0x20] ; mov rax, qword ptr [rdx + 0x10] ; mov qword ptr [r12], rax ; mov qword ptr [rdx + 0x10], 0 ; mov rcx, qword ptr [rbp - 8] ; xor rcx, rsp ; call 0x1803d6420 ; add rsp, 0x70 ; pop r15 ; pop r14 ; pop r12 ; pop rdi ; pop rsi ; pop rbx ; pop rbp ; ret ; int3 ; int3 ; int3 ; int3 |
| 2 | 0x18022d8e9 | 0x18022d8d0 | PEB(gs:[0x30]->+0x60)->PP(+0x20) | PP+0x10 set-from-register | store 0x10 (mov qword ptr [rax + 0x10], rdx) | mov rax, qword ptr gs:[0x30] ; mov qword ptr [rsp + 0x30], rbx ; mov qword ptr [rsp + 0x38], rbp ; mov qword ptr [rsp + 0x40], rsi ; mov rcx, qword ptr [rax + 0x60] ; mov qword ptr [rsp + 0x48], rdi ; mov rax, qword ptr [rcx + 0x20] ; mov qword ptr [rax + 0x10], rdx ; mov rax, qword ptr gs:[0x60] ; mov rax, qword ptr [rax + 0x18] ; mov rax, qword ptr [rax + 0x10] ; nop dword ptr [rax] |
| 3 | 0x18022da7e | 0x18022d8f2 | PEB(gs:[0x30]->+0x60)->PP(+0x20) | PP+0x10 zero-store | store 0x10 (mov qword ptr [rax + 0x10], rbp) | mov rax, qword ptr gs:[0x30] ; xor ebp, ebp ; mov rcx, qword ptr [rax + 0x60] ; mov rax, qword ptr [rcx + 0x20] ; mov qword ptr [rax + 0x10], rbp ; mov rax, qword ptr gs:[0x60] ; mov rax, qword ptr [rax + 0x18] ; mov rax, qword ptr [rax + 0x10] ; nop word ptr [rax + rax] ; mov r11, qword ptr [rax + 0x30] ; movsxd rcx, dword ptr [r11 + 0x3c] |
| 4 | 0x18023c7d1 | 0x18023c760 | PEB(gs:[0x30]->+0x60)->PP(+0x20) | PP+0x10 set-from-register | store 0x10 (mov qword ptr [rdx + 0x10], rcx) | mov rax, qword ptr gs:[0x30] ; mov rcx, qword ptr [rax + 0x60] ; mov rdx, qword ptr [rcx + 0x20] ; mov rax, qword ptr [rip + 0x2bc707] ; mov rcx, qword ptr [rax] ; mov qword ptr [rdx + 0x10], rcx ; call qword ptr [rip + 0x1af67a] ; test eax, eax ; je 0x18023c8f1 ; call qword ptr [rip + 0x1af2d4] ; mov ebx, eax ; cmp al, 0xd ; je 0x18023c916 ; cmp bl, 8 |
| 5 | 0x18023c8f1 | 0x18023c760 | PEB(gs:[0x30]->+0x60)->PP(+0x20) | PP+0x10 set-from-register | store 0x10 (mov qword ptr [rax + 0x10], r15) | mov rax, qword ptr gs:[0x30] ; mov rcx, qword ptr [rax + 0x60] ; mov rax, qword ptr [rcx + 0x20] ; mov qword ptr [rax + 0x10], r15 ; mov ecx, 0x14 ; call qword ptr [rip + 0x1ae8bf] ; jmp 0x18023c7d1 ; movabs rax, 0xa50877f6b1d15fc9 ; mov qword ptr [rsp + 0x20], rax ; mov rax, qword ptr [rsp + 0x20] ; mov qword ptr [rsp + 0x30], rax |
| 6 | 0x18023c977 | 0x18023c760 | PEB(gs:[0x30]->+0x60)->PP(+0x20) | PP+0x10 set-from-register | store 0x10 (mov qword ptr [rax + 0x10], r15) | mov rax, qword ptr gs:[0x30] ; mov rcx, qword ptr [rax + 0x60] ; mov rax, qword ptr [rcx + 0x20] ; mov qword ptr [rax + 0x10], r15 ; mov rsi, qword ptr [rsp + 0x60] ; mov ebx, dword ptr [rsi + 8] ; mov rdi, qword ptr [rsi] ; lea rdx, [rbp - 0x30] ; lea rcx, [rsp + 0x40] ; call 0x180094950 ; nop ; lea rax, [rip + 0x24ae03] ; mov qword ptr [rbp - 0x70], rax ; movups xmm1, xmmword ptr [rsp + 0x40] |
| 7 | 0x18023ca82 | 0x18023ca5d | PEB(gs:[0x30]->+0x60)->PP(+0x20) | PP+0x10 set-from-register | store 0x10 (mov qword ptr [rax + 0x10], rdx) | mov rax, qword ptr gs:[0x30] ; mov qword ptr [rsp + 0x38], rbx ; mov qword ptr [rsp + 0x48], rsi ; mov qword ptr [rsp + 0x20], rdi ; mov rcx, qword ptr [rax + 0x60] ; mov rax, qword ptr [rcx + 0x20] ; mov qword ptr [rax + 0x10], rdx ; mov rax, qword ptr gs:[0x60] ; mov rax, qword ptr [rax + 0x18] ; mov rax, qword ptr [rax + 0x10] ; nop word ptr [rax + rax] |
| 8 | 0x18023cb5b | 0x18023ca8b | PEB(gs:[0x30]->+0x60)->PP(+0x20) | PP+0x10 zero-store | store 0x10 (mov qword ptr [rax + 0x10], 0) | mov rax, qword ptr gs:[0x30] ; mov rdi, qword ptr [rsp + 0x20] ; mov rsi, qword ptr [rsp + 0x48] ; mov rbx, qword ptr [rsp + 0x38] ; mov rcx, qword ptr [rax + 0x60] ; mov rax, qword ptr [rcx + 0x20] ; mov qword ptr [rax + 0x10], 0 ; mov rbp, qword ptr [rsp + 0x40] ; xor eax, eax ; add rsp, 0x28 ; ret ; mov edx, 1 ; mov r8d, 5 |
| 9 | 0x18023cc91 | 0x18023cba0 | PEB(gs:[0x30]->+0x60)->PP(+0x20) | PP+0x10 set-from-register | store 0x10 (mov qword ptr [r8 + 0x10], rdx) | mov rcx, qword ptr gs:[0x30] ; mov rdx, qword ptr [rcx + 0x60] ; mov r8, qword ptr [rdx + 0x20] ; mov rcx, qword ptr [rip + 0x2bc247] ; mov rdx, qword ptr [rcx] ; mov qword ptr [r8 + 0x10], rdx ; lea rdx, [rbx + 0x40] ; cmp qword ptr [rbx + 0x58], 0xf ; jbe 0x18023ccbe ; mov rdx, qword ptr [rdx] ; movabs rax, 0xfe1304dc9ff42ce6 ; mov qword ptr [rbp - 0x50], rax ; mov rax, qword ptr [rbp - 0x50] |
| 10 | 0x18023cd34 | 0x18023cba0 | PEB(gs:[0x30]->+0x60)->PP(+0x20) | PP+0x10 set-from-register | store 0x10 (mov qword ptr [rax + 0x10], r14) | mov rax, qword ptr gs:[0x30] ; mov rcx, qword ptr [rax + 0x60] ; mov rax, qword ptr [rcx + 0x20] ; mov qword ptr [rax + 0x10], r14 ; xor eax, eax ; lea r11, [rsp + 0x70] ; mov rbx, qword ptr [r11 + 0x28] ; mov rsi, qword ptr [r11 + 0x30] ; mov rsp, r11 ; pop r14 ; pop rdi ; pop rbp ; ret ; mov rax, qword ptr gs:[0x30] ; mov rcx, qword ptr [rax + 0x60] ; mov rdx, qword ptr [rcx + 0x20] |
| 11 | 0x18023cd60 | 0x18023cba0 | PEB(gs:[0x30]->+0x60)->PP(+0x20) | PP+0x10 set-from-register | store 0x10 (mov qword ptr [rdx + 0x10], rcx) | mov rax, qword ptr gs:[0x30] ; mov rcx, qword ptr [rax + 0x60] ; mov rdx, qword ptr [rcx + 0x20] ; mov rax, qword ptr [rip + 0x2bc178] ; mov rcx, qword ptr [rax] ; mov qword ptr [rdx + 0x10], rcx ; movabs rax, 0xa50877f6c2fb71e6 ; mov qword ptr [rbp - 0x50], rax ; mov rax, qword ptr [rbp - 0x50] ; mov qword ptr [rbp - 0x40], rax ; movabs rcx, 0x32234733c73e88d0 |
| 12 | 0x18023ced9 | 0x18023ce80 | PEB(gs:[0x30]->+0x60)->PP(+0x20) | PP+0x10 set-from-register | store 0x10 (mov qword ptr [r8 + 0x10], rdx) | mov rcx, qword ptr gs:[0x30] ; mov rdx, qword ptr [rcx + 0x60] ; mov r8, qword ptr [rdx + 0x20] ; mov rcx, qword ptr [rip + 0x2bbfff] ; mov rdx, qword ptr [rcx] ; mov qword ptr [r8 + 0x10], rdx ; movabs rax, 0xa56543c58ae004d8 ; mov qword ptr [rsp + 0x20], rax ; mov rcx, qword ptr [rsp + 0x20] ; mov qword ptr [rsp + 0x50], rcx |
| 13 | 0x18023cfd8 | 0x18023ce80 | PEB(gs:[0x30]->+0x60)->PP(+0x20) | PP+0x10 zero-store | store 0x10 (mov qword ptr [rax + 0x10], 0) | mov rax, qword ptr gs:[0x30] ; mov rcx, qword ptr [rax + 0x60] ; mov rax, qword ptr [rcx + 0x20] ; mov qword ptr [rax + 0x10], 0 ; xor eax, eax ; add rsp, 0x70 ; pop rbx ; ret ; mov edx, 1 ; mov r8d, 5 ; call 0x180196690 ; int3 ; int3 ; int3 ; int3 ; int3 ; int3 ; int3 ; push rbx ; sub rsp, 0x70 |
| 14 | 0x18023d069 | 0x18023d010 | PEB(gs:[0x30]->+0x60)->PP(+0x20) | PP+0x10 set-from-register | store 0x10 (mov qword ptr [r8 + 0x10], rdx) | mov rcx, qword ptr gs:[0x30] ; mov rdx, qword ptr [rcx + 0x60] ; mov r8, qword ptr [rdx + 0x20] ; mov rcx, qword ptr [rip + 0x2bbe6f] ; mov rdx, qword ptr [rcx] ; mov qword ptr [r8 + 0x10], rdx ; movabs rax, 0xa56544c58ae004d8 ; mov qword ptr [rsp + 0x20], rax ; mov rcx, qword ptr [rsp + 0x20] ; mov qword ptr [rsp + 0x50], rcx |
| 15 | 0x18023d168 | 0x18023d010 | PEB(gs:[0x30]->+0x60)->PP(+0x20) | PP+0x10 zero-store | store 0x10 (mov qword ptr [rax + 0x10], 0) | mov rax, qword ptr gs:[0x30] ; mov rcx, qword ptr [rax + 0x60] ; mov rax, qword ptr [rcx + 0x20] ; mov qword ptr [rax + 0x10], 0 ; xor eax, eax ; add rsp, 0x70 ; pop rbx ; ret ; mov edx, 1 ; mov r8d, 5 ; call 0x180196690 ; int3 ; int3 ; int3 ; int3 ; int3 ; int3 ; int3 ; push rbx ; sub rsp, 0x70 |
| 16 | 0x18023d1f9 | 0x18023d1a0 | PEB(gs:[0x30]->+0x60)->PP(+0x20) | PP+0x10 set-from-register | store 0x10 (mov qword ptr [r8 + 0x10], rdx) | mov rcx, qword ptr gs:[0x30] ; mov rdx, qword ptr [rcx + 0x60] ; mov r8, qword ptr [rdx + 0x20] ; mov rcx, qword ptr [rip + 0x2bbcdf] ; mov rdx, qword ptr [rcx] ; mov qword ptr [r8 + 0x10], rdx ; movabs rax, 0xa56546c58ae004d8 ; mov qword ptr [rsp + 0x20], rax ; mov rcx, qword ptr [rsp + 0x20] ; mov qword ptr [rsp + 0x50], rcx |
| 17 | 0x18023d2f8 | 0x18023d1a0 | PEB(gs:[0x30]->+0x60)->PP(+0x20) | PP+0x10 zero-store | store 0x10 (mov qword ptr [rax + 0x10], 0) | mov rax, qword ptr gs:[0x30] ; mov rcx, qword ptr [rax + 0x60] ; mov rax, qword ptr [rcx + 0x20] ; mov qword ptr [rax + 0x10], 0 ; xor eax, eax ; add rsp, 0x70 ; pop rbx ; ret ; mov edx, 1 ; mov r8d, 5 ; call 0x180196690 ; int3 ; int3 ; int3 ; int3 ; int3 ; int3 ; int3 ; push rbx ; push rbp ; push rsi ; push rdi ; push r14 |
| 18 | 0x18023d34a | 0x18023d330 | PEB(gs:[0x30]->+0x60)->PP(+0x20) | PP+0x10 set-from-register | load 0x0; store 0x10 (mov qword ptr [rdx + 0x10], rcx) | mov rax, qword ptr gs:[0x30] ; mov rcx, qword ptr [rax + 0x60] ; mov rax, qword ptr [rip + 0x2bbb92] ; mov rdx, qword ptr [rcx + 0x20] ; mov rcx, qword ptr [rax] ; mov qword ptr [rdx + 0x10], rcx ; mov rax, qword ptr gs:[0x60] ; mov rax, qword ptr [rax + 0x18] ; mov rax, qword ptr [rax + 0x10] ; nop word ptr [rax + rax] ; mov r11, qword ptr [rax + 0x30] ; movsxd rcx, dword ptr [r11 + 0x3c] |
| 19 | 0x18023d744 | 0x18023d330 | PEB(gs:[0x30]->+0x60)->PP(+0x20) | PP+0x10 zero-store | store 0x10 (mov qword ptr [rax + 0x10], 0) | mov rax, qword ptr gs:[0x30] ; mov rcx, qword ptr [rax + 0x60] ; mov rax, qword ptr [rcx + 0x20] ; mov qword ptr [rax + 0x10], 0 ; xor eax, eax ; mov rcx, qword ptr [rsp + 0x50] ; xor rcx, rsp ; call 0x1803d6420 ; add rsp, 0x60 ; pop r14 ; pop rdi ; pop rsi ; pop rbp ; pop rbx ; ret ; int3 ; int3 ; int3 ; int3 ; int3 ; int3 ; int3 ; int3 ; int3 ; push rbx |
| 20 | 0x1803d65ed | 0x1803d65e0 | TEB+0x08 | TEB+0x08 read + CAS (not PEB) | n/a | mov rax, qword ptr gs:[0x30] ; mov rcx, qword ptr [rax + 8] ; xor eax, eax ; lock cmpxchg qword ptr [rip + 0x1173db], rcx ; je 0x1803d6619 ; cmp rcx, rax ; je 0x1803d6620 ; xor eax, eax ; lock cmpxchg qword ptr [rip + 0x1173c9], rcx ; jne 0x1803d6607 ; xor al, al ; add rsp, 0x28 ; ret ; mov al, 1 ; add rsp, 0x28 ; ret ; int3 ; int3 ; int3 ; int3 ; int3 ; int3 |

Two specifics read directly from bytes:

- `0x18022d8e9` and `0x18023d34a` load their PP+0x10 value through a global pointer: `mov r14,[rip+0x2cb613]`; `mov rdx,[r14]` (0x18022d8dd) and `mov rax,[rip+0x2bbb92]`; `mov rcx,[rax]` (0x18023d357 to 0x18023d362). Both point at the same .data slot, RVA `0x4F8EF0` (computed as `next_insn_VA + disp32`, both sites). The slot holds a pointer; the pointer's target holds the saved value.
- `0x18022d88c` saves PP+0x10 to an out pointer (`mov [r12], rax` at 0x18022d8a1) and zeroes it (`mov qword ptr [rdx+0x10], 0` at 0x18022d8a5). Its enclosing function `0x18022d300` also contains 5 gs:[0x60] walkers.

## 4. Unlink and hide verdict

| Question | Answer | Basis |
|---|---|---|
| Unlink from InLoadOrderModuleList? | **No** | No store to entry `+0x0` or `+0x8` inside any PEB-reading function or its direct callees (sec 5). The 34 reg-agnostic unlink-shape functions in the file do not intersect the PEB set (sec 5). |
| Unlink from InMemoryOrderModuleList? | **No** | No store at entry `+0x10`/`+0x18` (list links) in PEB-reading code. Store sweep: none in PEB set. |
| Unlink from InInitializationOrderModuleList? | **No** | No store at entry `+0x20`/`+0x28` in PEB-reading code. |
| Zero DllBase (+0x30)? | **No** | 0 stores of zero to `+0x30` in PEB functions. The 2 `movups [rax+0x30]` hits inside `0x18027dd10` and `0x1802213e0`/`0x180233940` are heap-object field inits (sec 5). |
| Clear BaseDllName (+0x58) / FullDllName (+0x48)? | **No** | No store to `+0x48`/`+0x58` in PEB functions. Hits in direct callees are object constructors (sec 5). |
| Name hide / image-base hide? | **No evidence** | No PEB-field write other than PP+0x10. |
| PEB-derived writes elsewhere? | **Yes, PP+0x10 only** | 19 sites (sec 3b): 1 save-then-zero, 6 zero-stores, 12 set-from-register. |

Reading: Potassium.dll reads Ldr to resolve exports and never edits an LDR entry. The DLL's own entry therefore remains in all three module lists as seen from this file.

## 5. Overlap and callee analysis

- Functions with a reg-agnostic unlink shape (load `[B+0]`, `[B+8]`; store `[X+8]<-Y`, `[Y+0]<-X`): **34** functions in the file. Intersection with PEB-reading functions (23 incl. gs:[0x30]-PP functions): **none**. Intersection with direct callees of PEB-reading functions (64 direct call targets): **none**.
- Stores to LDR-entry-type displacements anywhere in the file: 26647 (mostly generic struct writes; not usable alone). Stores at `+0x30/+0x48/+0x58/+0x5A` inside PEB functions or direct callees: 12 hits. Sampled and read: `0x1802213e0` (alloc `0x1803d6440`, then zero-init), `0x180233940` (alloc, zero-init, vtable store `lea [rip]`; `[rdi+0x58]=-1`), `0x1802ca900` (alloc, indirect calls via `[rax+0x20]`), `0x1802eb100` (vtable slot `[rax]` / `[rax+0x40]` indirect calls, `[rsi+0x58]` field of freshly allocated object). The rest of the 12 are the same allocation-then-init shape; they were not each read.
- Of the 64 direct call targets of the 23 PEB-reading functions, 2 are themselves PEB-reading functions (`0x18022d300`, `0x18027f200`). They are already in the PEB set analysed above. The other 62 contain no `gs:[0x60]`/`gs:[0x30]` site.

## 6. Caveats

- This is the on-disk DLL only. The gap02 verdict file records that the outer `Potassium.exe` has no `gs:[0x60]` and no unlink shape. If the unlink is done at runtime by code not in this DLL's `.text`, this scan cannot see it. No such code is indicated: `.text` is the only exec section and the 11,147-entry pdata covers it.
- The 0x30 TEB route is detected by the same regex pattern, so a TEB `gs:[0x30]` load followed by a PEB via a different register (`mov [reg+0x60]` after a `mov reg2, reg`) is covered only where the chain tracker follows it (it does for all 19 PP sites). A TEB-indirect PEB read through a register copied through a non-`mov` op would be missed.
- `.rdata`/`.data` could hold code-like bytes or encrypted stubs; none were scanned for PEB shapes. The shapes searched here are the canonical x64 encodings.
- Struct field labels (PEB+0x18 Ldr, Ldr+0x10/+0x30, LDR_DATA_TABLE_ENTRY +0x0/+0x8/+0x30/+0x48/+0x58, PP+0x10 ConsoleHandle label, TEB+0x8/+0x40/+0x60) are public layout labels, not verified against a local ntdll in this session. Usage is consistent with those labels (walker reads Ldr and DllBase; save/zero of PP+0x10 around calls).
- The 34 unlink-shape functions are outside the PEB set. What they do was not read. They are not PEB readers and not direct callees of PEB readers.

## 7. Next

- Read the walker loop body (after the export parse) for the 14 walker functions to confirm the name/hash compare and that the walk returns a DllBase, not an entry pointer. Not done here.
- Read the call sites that bracket the PP+0x10 save/zero/restore (0x18022d300, 0x18022d8f2, 0x18023ca8b, 0x18023d330) to name the callee the zero protects against. Not done here.
- Unlink mechanism, as scoped in the Phase-B gap list, is not in Potassium.dll's `.text`. Remaining search target: the outer Potassium.exe at runtime or an unpacked stage, neither covered by this scan.

