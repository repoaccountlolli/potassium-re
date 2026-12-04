# r3-12 Potassium deep reads: raw disasm appendix (2026-12-01)

Companion to 2026-12-01-r3-12-potassium-deep-reads.md. Raw capstone dumps (bytes column removed). Image base 0x180000000. Source: C:/Users/dasti/Downloads/CorvusExec/OpXOyuApWKTlFzrV/bin/Potassium.dll (sha256 e3a33383...).

## A. FUN_180343AE0 (smtp_statemach_act), pdata [0x180343AE0,0x1803440B8), 0x5D8 bytes, full
```
0x180343ae0  mov qword ptr [rsp + 8], rbx
0x180343ae5  push rbp
0x180343ae6  push rsi
0x180343ae7  push rdi
0x180343ae8  push r12
0x180343aea  push r13
0x180343aec  push r14
0x180343aee  push r15
0x180343af0  sub rsp, 0x40
0x180343af4  xor r12d, r12d
0x180343af7  lea r14, [rdx + 0x668]
0x180343afe  mov qword ptr [rsp + 0x30], r12
0x180343b03  mov r13, rdx
0x180343b06  mov rdi, rcx
0x180343b09  lea rsi, [rip - 0x343b10]
0x180343b10  lea rbp, [rip + 0xc3de9]
0x180343b17  nop word ptr [rax + rax]
0x180343b20  cmp dword ptr [r14 + 0xd0], 5
0x180343b28  jne 0x180343bb2
0x180343b2e  mov rbx, qword ptr [rdi + 0x18]
0x180343b32  xor edx, edx
0x180343b34  mov rcx, rbx
0x180343b37  mov byte ptr [rsp + 0x88], r12b
0x180343b3f  call 0x180313650
0x180343b44  test al, al
0x180343b46  jne 0x180343b65
0x180343b48  xor r8d, r8d
0x180343b4b  mov rdx, rbx
0x180343b4e  mov rcx, rdi
0x180343b51  call 0x180310c40
0x180343b56  test eax, eax
0x180343b58  jne 0x18034406e
0x180343b5e  mov qword ptr [rbx + 0x3b0], rbp
0x180343b65  lea r9, [rsp + 0x88]
0x180343b6d  xor r8d, r8d
0x180343b70  xor edx, edx
0x180343b72  mov rcx, rdi
0x180343b75  call 0x180312bc0
0x180343b7a  test eax, eax
0x180343b7c  jne 0x18034406e
0x180343b82  movzx ecx, byte ptr [rsp + 0x88]
0x180343b8a  test cl, cl
0x180343b8c  je 0x180343ba4
0x180343b8e  mov byte ptr [rbx + 0x748], cl
0x180343b94  mov rcx, rdi
0x180343b97  call 0x180343010
0x180343b9c  test eax, eax
0x180343b9e  jne 0x18034406e
0x180343ba4  cmp dword ptr [r14 + 0xd0], 5
0x180343bac  je 0x18034406e
0x180343bb2  cmp qword ptr [r14 + 0x18], r12
0x180343bb6  jne 0x180344063
0x180343bbc  nop dword ptr [rax]
0x180343bc0  lea rax, [rsp + 0x30]
0x180343bc5  mov r8, r14
0x180343bc8  lea r9, [rsp + 0x90]
0x180343bd0  mov qword ptr [rsp + 0x20], rax
0x180343bd5  xor edx, edx
0x180343bd7  mov rcx, rdi
0x180343bda  call 0x180360c10
0x180343bdf  mov ebp, eax
0x180343be1  test eax, eax
0x180343be3  jne 0x18034406e
0x180343be9  cmp dword ptr [r14 + 0xd0], 0xc
0x180343bf1  mov ebx, dword ptr [rsp + 0x90]
0x180343bf8  je 0x180343c05
0x180343bfa  cmp ebx, 1
0x180343bfd  je 0x180343c05
0x180343bff  mov dword ptr [rdi + 0x1410], ebx
0x180343c05  test ebx, ebx
0x180343c07  je 0x18034405f
0x180343c0d  mov r9d, dword ptr [r14 + 0xd0]
0x180343c14  lea eax, [r9 - 1]
0x180343c18  cmp eax, 0xb
0x180343c1b  ja 0x180344005
0x180343c21  cdqe
0x180343c23  mov ecx, dword ptr [rsi + rax*4 + 0x344088]
0x180343c2a  add rcx, rsi
0x180343c2d  jmp rcx
0x180343c2f  lea eax, [rbx - 0xc8]
0x180343c35  mov rcx, rdi
0x180343c38  cmp eax, 0x64
0x180343c3b  jb 0x180343c56
0x180343c3d  mov r8d, ebx
0x180343c40  lea rdx, [rip + 0xc3e99]
0x180343c47  call 0x180318f90
0x180343c4c  mov ebp, 8
0x180343c51  jmp 0x180343fff
0x180343c56  call 0x180343010
0x180343c5b  mov ebp, eax
0x180343c5d  jmp 0x180343fff
0x180343c62  mov r8d, ebx
0x180343c65  mov rdx, r13
0x180343c68  mov rcx, rdi
0x180343c6b  call 0x1803437c0
0x180343c70  mov ebp, eax
0x180343c72  jmp 0x180343fff
0x180343c77  lea eax, [rbx - 0xc8]
0x180343c7d  mov ebp, r12d
0x180343c80  cmp eax, 0x64
0x180343c83  jb 0x180343fcb
0x180343c89  mov r8d, ebx
0x180343c8c  lea rdx, [rip + 0xc3e95]
0x180343c93  mov rcx, rdi
0x180343c96  call 0x180318f90
0x180343c9b  mov ebp, 9
0x180343ca0  jmp 0x180343fff
0x180343ca5  mov rsi, qword ptr [rdi + 0x18]
0x180343ca9  mov ebp, r12d
0x180343cac  cmp qword ptr [rsi + 0x6e8], rbp
0x180343cb3  jne 0x18034405a
0x180343cb9  cmp ebx, 0xdc
0x180343cbf  je 0x180343cec
0x180343cc1  cmp byte ptr [rdi + 0x9fc], 1
0x180343cc8  mov rcx, rdi
0x180343ccb  je 0x180343ce3
0x180343ccd  mov r8d, ebx
0x180343cd0  lea rdx, [rip + 0xc3e31]
0x180343cd7  call 0x180318f90
0x180343cdc  mov ebp, 0x40
0x180343ce1  jmp 0x180343d2a
0x180343ce3  call 0x180342cb0
0x180343ce8  mov ebp, eax
0x180343cea  jmp 0x180343d2a
0x180343cec  movsxd rax, dword ptr [rsi + 0x738]
0x180343cf3  cmp eax, 5
0x180343cf6  je 0x180343d20
0x180343cf8  mov r8, rax
0x180343cfb  lea r9, [rip + 0xc3cc6]
0x180343d02  lea rax, [rip - 0x343d09]
0x180343d09  mov rcx, rdi
0x180343d0c  lea rdx, [rip + 0xc3d05]
0x180343d13  mov r8, qword ptr [rax + r8*8 + 0x407790]
0x180343d1b  call 0x180319360
0x180343d20  mov dword ptr [rsi + 0x738], 5
0x180343d2a  test ebp, ebp
0x180343d2c  jne 0x18034405f
0x180343d32  cmp dword ptr [r14 + 0xd0], 5
0x180343d3a  je 0x180343b09
0x180343d40  jmp 0x180344039
0x180343d45  mov rcx, qword ptr [rdi + 0x18]
0x180343d49  lea r9, [rsp + 0x98]
0x180343d51  add rcx, 0x710
0x180343d58  mov r8d, ebx
0x180343d5b  mov rdx, rdi
0x180343d5e  call 0x180361560
0x180343d63  mov ebp, eax
0x180343d65  test eax, eax
0x180343d67  jne 0x180343fff
0x180343d6d  mov eax, dword ptr [rsp + 0x98]
0x180343d74  test eax, eax
0x180343d76  je 0x180343d86
0x180343d78  cmp eax, 2
0x180343d7b  jne 0x180343fff
0x180343d81  jmp 0x180343fcb
0x180343d86  lea rdx, [rip + 0xc3483]
0x180343d8d  mov rcx, rdi
0x180343d90  call 0x180318f90
0x180343d95  mov ebp, 0x43
0x180343d9a  jmp 0x180343fff
0x180343d9f  mov rcx, qword ptr [rdi + 0x18]
0x180343da3  mov ebp, r12d
0x180343da6  mov rsi, qword ptr [rdi + 0x190]
0x180343dad  add rcx, 0x6c8
0x180343db4  call 0x18010cd70
0x180343db9  mov r8, rax
0x180343dbc  mov rcx, qword ptr [rdi + 0x18]
0x180343dc0  mov r9, qword ptr [rcx + 0x6f0]
0x180343dc7  cmp qword ptr [rsi + 0x10], rbp
0x180343dcb  je 0x180343e2b
0x180343dcd  lea ecx, [rbx - 0xc8]
0x180343dd3  cmp ecx, 0x64
0x180343dd6  jb 0x180343de5
0x180343dd8  cmp ebx, 0x229
0x180343dde  je 0x180343de5
0x180343de0  cmp ebx, 1
0x180343de3  jne 0x180343e3b
0x180343de5  cmp byte ptr [rdi + 0x1b2], bpl
0x180343dec  jne 0x180343dfd
0x180343dee  mov edx, 1
0x180343df3  mov rcx, rdi
0x180343df6  call 0x18031a7f0
0x180343dfb  mov ebp, eax
0x180343dfd  cmp ebx, 1
0x180343e00  je 0x180343fff
0x180343e06  mov rax, qword ptr [rsi + 0x10]
0x180343e0a  test rax, rax
0x180343e0d  je 0x180343e63
0x180343e0f  mov rax, qword ptr [rax + 8]
0x180343e13  mov rcx, rdi
0x180343e16  mov qword ptr [rsi + 0x10], rax
0x180343e1a  test rax, rax
0x180343e1d  je 0x180343e57
0x180343e1f  call 0x180342d90
0x180343e24  mov ebp, eax
0x180343e26  jmp 0x180343fff
0x180343e2b  lea eax, [rbx - 0xc8]
0x180343e31  cmp eax, 0x64
0x180343e34  jb 0x180343de5
0x180343e36  cmp ebx, 1
0x180343e39  je 0x180343de5
0x180343e3b  mov r8d, ebx
0x180343e3e  lea rdx, [rip + 0xc3d43]
0x180343e45  mov rcx, rdi
0x180343e48  call 0x180318f90
0x180343e4d  mov ebp, 8
0x180343e52  jmp 0x180343fff
0x180343e57  xor edx, edx
0x180343e59  call 0x180343770
0x180343e5e  jmp 0x180343fff
0x180343e63  mov rbx, qword ptr [rdi + 0x18]
0x180343e67  movsxd rax, dword ptr [rbx + 0x738]
0x180343e6e  test eax, eax
0x180343e70  je 0x180343ff8
0x180343e76  mov r8, rax
0x180343e79  lea rax, [rip - 0x343e80]
0x180343e80  mov r8, qword ptr [rax + r8*8 + 0x407790]
0x180343e88  jmp 0x180343fe2
0x180343e8d  lea eax, [rbx - 0xc8]
0x180343e93  mov rcx, rdi
0x180343e96  cmp eax, 0x64
0x180343e99  jb 0x180343f13
0x180343e9b  mov r8d, ebx
0x180343e9e  lea rdx, [rip + 0xc3cfb]
0x180343ea5  call 0x180318f90
0x180343eaa  mov ebp, 0x37
0x180343eaf  jmp 0x180343fff
0x180343eb4  mov r8, qword ptr [rdi + 0x190]
0x180343ebb  lea eax, [rbx - 0xc8]
0x180343ec1  cmp eax, 0x64
0x180343ec4  jb 0x180343efa
0x180343ec6  cmp byte ptr [rdi + 0xa06], r12b
0x180343ecd  jne 0x180343eef
0x180343ecf  mov dword ptr [r8 + 0x18], ebx
0x180343ed3  lea rdx, [rip + 0xc3cd6]
0x180343eda  mov r8d, ebx
0x180343edd  mov rcx, rdi
0x180343ee0  call 0x180318f90
0x180343ee5  mov ebp, 0x37
0x180343eea  jmp 0x180343fff
0x180343eef  cmp eax, 0x64
0x180343ef2  jb 0x180343efa
0x180343ef4  mov dword ptr [r8 + 0x18], ebx
0x180343ef8  jmp 0x180343eff
0x180343efa  mov byte ptr [r8 + 0x28], 1
0x180343eff  mov rax, qword ptr [r8 + 0x10]
0x180343f03  mov rcx, qword ptr [rax + 8]
0x180343f07  mov qword ptr [r8 + 0x10], rcx
0x180343f0b  test rcx, rcx
0x180343f0e  mov rcx, rdi
0x180343f11  je 0x180343f1f
0x180343f13  call 0x180343620
0x180343f18  mov ebp, eax
0x180343f1a  jmp 0x180343fff
0x180343f1f  cmp byte ptr [r8 + 0x28], r12b
0x180343f23  jne 0x180343f3f
0x180343f25  mov r8d, dword ptr [r8 + 0x18]
0x180343f29  lea rdx, [rip + 0xc3c90]
0x180343f30  call 0x180318f90
0x180343f35  mov ebp, 0x37
0x180343f3a  jmp 0x180343fff
0x180343f3f  lea r9, [rip + 0xc3aaa]
0x180343f46  mov rdx, r14
0x180343f49  lea r8, [rip + 0xf23a8]
0x180343f50  call 0x180360e90
0x180343f55  mov ebp, eax
0x180343f57  test eax, eax
0x180343f59  jne 0x180343fff
0x180343f5f  mov edx, 0xa
0x180343f64  mov rcx, rdi
0x180343f67  call 0x180343770
0x180343f6c  jmp 0x180343fff
0x180343f71  mov ebp, r12d
0x180343f74  mov rcx, rdi
0x180343f77  cmp ebx, 0x162
0x180343f7d  je 0x180343f95
0x180343f7f  mov r8d, ebx
0x180343f82  lea rdx, [rip + 0xc3c57]
0x180343f89  call 0x180318f90
0x180343f8e  mov ebp, 0x37
0x180343f93  jmp 0x180343fff
0x180343f95  mov rdx, qword ptr [rdi + 0x11f0]
0x180343f9c  call 0x18032fbe0
0x180343fa1  xor r9d, r9d
0x180343fa4  mov edx, 2
0x180343fa9  mov r8, 0xffffffffffffffff
0x180343fb0  mov rcx, rdi
0x180343fb3  call 0x180325680
0x180343fb8  jmp 0x180343fcb
0x180343fba  cmp ebx, 0xfa
0x180343fc0  mov ebp, r12d
0x180343fc3  mov eax, 8
0x180343fc8  cmovne ebp, eax
0x180343fcb  mov rbx, qword ptr [rdi + 0x18]
0x180343fcf  movsxd rax, dword ptr [rbx + 0x738]
0x180343fd6  test eax, eax
0x180343fd8  je 0x180343ff8
0x180343fda  mov r8, qword ptr [rsi + rax*8 + 0x407790]
0x180343fe2  lea r9, [rip + 0xc39b7]
0x180343fe9  mov rcx, rdi
0x180343fec  lea rdx, [rip + 0xc3a25]
0x180343ff3  call 0x180319360
0x180343ff8  mov dword ptr [rbx + 0x738], r12d
0x180343fff  test ebp, ebp
0x180344001  jne 0x18034405f
0x180344003  jmp 0x180344039
0x180344005  mov rbx, qword ptr [rdi + 0x18]
0x180344009  movsxd rax, dword ptr [rbx + 0x738]
0x180344010  test eax, eax
0x180344012  je 0x180344032
0x180344014  mov r8, qword ptr [rsi + rax*8 + 0x407790]
0x18034401c  lea r9, [rip + 0xc397d]
0x180344023  lea rdx, [rip + 0xc39ee]
0x18034402a  mov rcx, rdi
0x18034402d  call 0x180319360
0x180344032  mov dword ptr [rbx + 0x738], r12d
0x180344039  cmp dword ptr [r14 + 0xd0], r12d
0x180344040  je 0x18034405f
0x180344042  mov rcx, r14
0x180344045  call 0x180360bc0
0x18034404a  test al, al
0x18034404c  je 0x18034405f
0x18034404e  lea rsi, [rip - 0x344055]
0x180344055  jmp 0x180343bc0
0x18034405a  mov ebp, 8
0x18034405f  mov eax, ebp
0x180344061  jmp 0x18034406e
0x180344063  mov rdx, r14
0x180344066  mov rcx, rdi
0x180344069  call 0x180360ab0
0x18034406e  mov rbx, qword ptr [rsp + 0x80]
0x180344076  add rsp, 0x40
0x18034407a  pop r15
0x18034407c  pop r14
0x18034407e  pop r13
0x180344080  pop r12
0x180344082  pop rdi
0x180344083  pop rsi
0x180344084  pop rbp
0x180344085  ret
0x180344086  nop
```

## B. FUN_180342380 (smtp_connect), pdata [0x180342380,0x180342573), 0x1F3 bytes, full
```
0x180342380  mov qword ptr [rsp + 0x18], rbx
0x180342385  mov qword ptr [rsp + 0x20], rbp
0x18034238a  push rsi
0x18034238b  push rdi
0x18034238c  push r14
0x18034238e  sub rsp, 0x450
0x180342395  mov rax, qword ptr [rip + 0x19c924]
0x18034239c  xor rax, rsp
0x18034239f  mov qword ptr [rsp + 0x440], rax
0x1803423a7  mov rdi, qword ptr [rcx + 0x18]
0x1803423ab  mov r14, rdx
0x1803423ae  mov byte ptr [rdx], 0
0x1803423b1  mov rsi, rcx
0x1803423b4  xor edx, edx
0x1803423b6  mov rcx, rdi
0x1803423b9  call 0x18031c380
0x1803423be  lea rax, [rip + 0x171b]
0x1803423c5  mov qword ptr [rdi + 0x6a0], 0x1d4c0
0x1803423d0  mov qword ptr [rdi + 0x6f8], rax
0x1803423d7  lea rbp, [rdi + 0x710]
0x1803423de  lea rax, [rip + 0x79b]
0x1803423e5  mov rdx, rsi
0x1803423e8  lea r8, [rip + 0xc5361]
0x1803423ef  mov qword ptr [rdi + 0x700], rax
0x1803423f6  mov rcx, rbp
0x1803423f9  call 0x180361ba0
0x1803423fe  lea rcx, [rdi + 0x668]
0x180342405  call 0x180360b70
0x18034240a  mov rbx, qword ptr [rdi + 0x208]
0x180342411  xor ecx, ecx
0x180342413  test rbx, rbx
0x180342416  je 0x180342496
0x180342418  movzx eax, byte ptr [rbx]
0x18034241b  test al, al
0x18034241d  je 0x18034248b
0x18034241f  mov rcx, rbx
0x180342422  cmp al, 0x3d
0x180342424  je 0x180342431
0x180342426  movzx eax, byte ptr [rbx + 1]
0x18034242a  inc rbx
0x18034242d  test al, al
0x18034242f  jne 0x180342422
0x180342431  movzx eax, byte ptr [rbx]
0x180342434  lea rdi, [rbx + 1]
0x180342438  test al, al
0x18034243a  je 0x18034244f
0x18034243c  nop dword ptr [rax]
0x180342440  cmp al, 0x3b
0x180342442  je 0x18034244f
0x180342444  movzx eax, byte ptr [rbx + 1]
0x180342448  inc rbx
0x18034244b  test al, al
0x18034244d  jne 0x180342440
0x18034244f  mov r8d, 5
0x180342455  lea rdx, [rip + 0xc4d80]
0x18034245c  call 0x1803211d0
0x180342461  test eax, eax
0x180342463  je 0x18034247a
0x180342465  mov r8, rbx
0x180342468  mov rdx, rdi
0x18034246b  sub r8, rdi
0x18034246e  mov rcx, rbp
0x180342471  call 0x180361c40
0x180342476  mov ecx, eax
0x180342478  jmp 0x18034247f
0x18034247a  mov ecx, 3
0x18034247f  cmp byte ptr [rbx], 0x3b
0x180342482  jne 0x180342487
0x180342484  inc rbx
0x180342487  test ecx, ecx
0x180342489  je 0x180342413
0x18034248b  test ecx, ecx
0x18034248d  je 0x180342496
0x18034248f  mov eax, ecx
0x180342491  jmp 0x18034254b
0x180342496  mov rcx, qword ptr [rsi + 0x1240]
0x18034249d  mov rbx, qword ptr [rsi + 0x18]
0x1803424a1  inc rcx
0x1803424a4  cmp byte ptr [rcx], 0
0x1803424a7  jne 0x1803424ca
0x1803424a9  mov edx, 0x401
0x1803424ae  lea rcx, [rsp + 0x30]
0x1803424b3  call 0x180362540
0x1803424b8  test eax, eax
0x1803424ba  lea rcx, [rsp + 0x30]
0x1803424bf  lea rdx, [rip + 0xbbcca]
0x1803424c6  cmovne rcx, rdx
0x1803424ca  lea r8, [rbx + 0x740]
0x1803424d1  mov dword ptr [rsp + 0x20], 3
0x1803424d9  xor r9d, r9d
0x1803424dc  xor edx, edx
0x1803424de  call 0x180324980
0x1803424e3  test eax, eax
0x1803424e5  jne 0x18034254b
0x1803424e7  mov rbx, qword ptr [rsi + 0x18]
0x1803424eb  movsxd rax, dword ptr [rbx + 0x738]
0x1803424f2  cmp eax, 1
0x1803424f5  je 0x18034251b
0x1803424f7  mov r8, rax
0x1803424fa  lea r9, [rip + 0xc54a7]
0x180342501  lea rax, [rip + 0xc5288]
0x180342508  mov rcx, rsi
0x18034250b  lea rdx, [rip + 0xc5506]
0x180342512  mov r8, qword ptr [rax + r8*8]
0x180342516  call 0x180319360
0x18034251b  mov dword ptr [rbx + 0x738], 1
0x180342525  xor r9d, r9d
0x180342528  mov rbx, qword ptr [rsi + 0x18]
0x18034252c  xor r8d, r8d
0x18034252f  mov rcx, rsi
0x180342532  lea rdx, [rbx + 0x668]
0x180342539  call 0x1803610b0
0x18034253e  cmp dword ptr [rbx + 0x738], 0
0x180342545  sete cl
0x180342548  mov byte ptr [r14], cl
0x18034254b  mov rcx, qword ptr [rsp + 0x440]
0x180342553  xor rcx, rsp
0x180342556  call 0x1803d6420
0x18034255b  lea r11, [rsp + 0x450]
0x180342563  mov rbx, qword ptr [r11 + 0x30]
0x180342567  mov rbp, qword ptr [r11 + 0x38]
0x18034256b  mov rsp, r11
0x18034256e  pop r14
0x180342570  pop rdi
0x180342571  pop rsi
0x180342572  ret
```

## C. FUN_18034BB50 (SMB request-state), first 1024 bytes
```
0x18034bb50  push rbp
0x18034bb52  push rsi
0x18034bb53  push r12
0x18034bb55  push r14
0x18034bb57  push r15
0x18034bb59  lea rbp, [rsp - 0x3f0]
0x18034bb61  sub rsp, 0x4f0
0x18034bb68  mov rax, qword ptr [rip + 0x193151]
0x18034bb6f  xor rax, rsp
0x18034bb72  mov qword ptr [rbp + 0x3d0], rax
0x18034bb79  mov r15, qword ptr [rcx + 0x18]
0x18034bb7d  xor r8d, r8d
0x18034bb80  mov rsi, rcx
0x18034bb83  mov r12, qword ptr [rcx + 0x190]
0x18034bb8a  mov r14d, 7
0x18034bb90  mov qword ptr [rsp + 0x50], rdx
0x18034bb95  mov qword ptr [rsp + 0x40], r8
0x18034bb9a  cmp byte ptr [rcx + 0x1401], r8b
0x18034bba1  je 0x18034bbc2
0x18034bba3  cmp qword ptr [rcx + 0x11f0], r8
0x18034bbaa  jge 0x18034bbc2
0x18034bbac  lea rdx, [rip + 0xbdcb5]
0x18034bbb3  call 0x180318f90
0x18034bbb8  mov eax, 0x37
0x18034bbbd  jmp 0x18034c4c6
0x18034bbc2  mov qword ptr [rsp + 0x530], rbx
0x18034bbca  mov qword ptr [rsp + 0x4e8], rdi
0x18034bbd2  mov qword ptr [rsp + 0x4e0], r13
0x18034bbda  mov r13, 0xffffffffffffffff
0x18034bbe1  cmp dword ptr [r12], r8d
0x18034bbe5  jne 0x18034bd2f
0x18034bbeb  mov rax, qword ptr [r15 + 0x680]
0x18034bbf2  mov rcx, r13
0x18034bbf5  inc rcx
0x18034bbf8  cmp byte ptr [rax + rcx], r8b
0x18034bbfc  jne 0x18034bbf5
0x18034bbfe  mov rdx, qword ptr [r15 + 0x80]
0x18034bc05  mov rax, r13
0x18034bc08  nop dword ptr [rax + rax]
0x18034bc10  cmp byte ptr [rdx + rax + 1], r8b
0x18034bc15  lea rax, [rax + 1]
0x18034bc19  jne 0x18034bc10
0x18034bc1b  lea rdi, [rax + 0xa]
0x18034bc1f  add rdi, rcx
0x18034bc22  cmp rdi, 0x400
0x18034bc29  jbe 0x18034bc44
0x18034bc2b  mov edx, 1
0x18034bc30  mov rcx, r15
0x18034bc33  mov ebx, 0x3f
0x18034bc38  call 0x18031c380
0x18034bc3d  mov eax, ebx
0x18034bc3f  jmp 0x18034c4ae
0x18034bc44  xor eax, eax
0x18034bc46  lea rcx, [rbp - 0x65]
0x18034bc4a  mov qword ptr [rbp - 0x70], rax
0x18034bc4e  mov rdx, rdi
0x18034bc51  mov word ptr [rbp - 0x68], ax
0x18034bc55  mov byte ptr [rbp - 0x66], al
0x18034bc58  lea rax, [rip + 0xbdbf1]
0x18034bc5f  mov qword ptr [rsp + 0x30], rax
0x18034bc64  mov word ptr [rbp - 0x69], r8w
0x18034bc69  mov word ptr [rbp - 0x70], 0xff04
0x18034bc6f  mov rax, qword ptr [r15 + 0x680]
0x18034bc76  mov r9, qword ptr [r15 + 0x80]
0x18034bc7d  mov qword ptr [rsp + 0x28], r8
0x18034bc82  lea r8, [rip + 0xbdbcf]
0x18034bc89  mov qword ptr [rsp + 0x20], rax
0x18034bc8e  call 0x18031fbd0
0x18034bc93  mov rbx, qword ptr [rsi + 0x18]
0x18034bc97  lea r9, [rdi + 0xb]
0x18034bc9b  mov word ptr [rbp - 0x67], di
0x18034bc9f  mov r8b, 0x75
0x18034bca2  mov rcx, rsi
0x18034bca5  mov rdx, qword ptr [rbx + 0x6a0]
0x18034bcac  call 0x18034c5a0
0x18034bcb1  mov rcx, qword ptr [rbx + 0x6a0]
0x18034bcb8  lea r8, [rdi + 0xb]
0x18034bcbc  add rcx, 0x24
0x18034bcc0  lea rdx, [rbp - 0x70]
0x18034bcc4  call 0x1803d76b8
0x18034bcc9  mov rbx, qword ptr [rsi + 0x18]
0x18034bccd  lea rax, [rbp - 0x80]
0x18034bcd1  add rdi, 0x2f
0x18034bcd5  mov qword ptr [rsp + 0x20], rax
0x18034bcda  xor r9d, r9d
0x18034bcdd  mov r8, rdi
0x18034bce0  mov rcx, rsi
0x18034bce3  mov rdx, qword ptr [rbx + 0x6a0]
0x18034bcea  call 0x1803255a0
0x18034bcef  test eax, eax
0x18034bcf1  jne 0x18034bd18
0x18034bcf3  cmp qword ptr [rbp - 0x80], rdi
0x18034bcf7  je 0x18034bd0b
0x18034bcf9  mov qword ptr [rbx + 0x6b0], rdi
0x18034bd00  mov rax, qword ptr [rbp - 0x80]
0x18034bd04  mov qword ptr [rbx + 0x6b8], rax
0x18034bd0b  mov qword ptr [rbx + 0x6a8], 0
0x18034bd16  xor eax, eax
0x18034bd18  mov ebx, eax
0x18034bd1a  test eax, eax
0x18034bd1c  jne 0x18034bdc0
0x18034bd22  mov rax, qword ptr [rsi + 0x190]
0x18034bd29  mov dword ptr [rax], 1
0x18034bd2f  lea rdx, [rsp + 0x40]
0x18034bd34  mov rcx, rsi
0x18034bd37  call 0x18034c640
0x18034bd3c  mov ebx, eax
0x18034bd3e  test eax, eax
0x18034bd40  je 0x18034bd47
0x18034bd42  cmp eax, 0x51
0x18034bd45  jne 0x18034bdc0
0x18034bd47  mov rdi, qword ptr [rsp + 0x40]
0x18034bd4c  test rdi, rdi
0x18034bd4f  je 0x18034c4ac
0x18034bd55  mov eax, dword ptr [r12]
0x18034bd59  dec eax
0x18034bd5b  cmp eax, 5
0x18034bd5e  ja 0x18034c4a1
0x18034bd64  lea rdx, [rip - 0x34bd6b]
0x18034bd6b  cdqe
0x18034bd6d  mov r8d, 5
0x18034bd73  mov ecx, dword ptr [rdx + rax*4 + 0x34c4e8]
0x18034bd7a  add rcx, rdx
0x18034bd7d  jmp rcx
0x18034bd7f  cmp dword ptr [rdi + 9], 0
0x18034bd83  je 0x18034bdd4
0x18034bd85  mov dword ptr [r12 + 0x14], 0x4e
0x18034bd8e  cmp dword ptr [rdi + 9], 0x50001
0x18034bd95  jne 0x18034bda0
0x18034bd97  mov dword ptr [r12 + 0x14], 9
0x18034bda0  mov qword ptr [r15 + 0x6c0], 0
0x18034bdab  mov rax, qword ptr [rsp + 0x50]
0x18034bdb0  mov ebx, dword ptr [r12 + 0x14]
0x18034bdb5  mov byte ptr [rax], 1
0x18034bdb8  test ebx, ebx
0x18034bdba  je 0x18034c495
0x18034bdc0  mov edx, 1
0x18034bdc5  mov rcx, r15
0x18034bdc8  call 0x18031c380
0x18034bdcd  mov eax, ebx
0x18034bdcf  jmp 0x18034c4ae
0x18034bdd4  movzx eax, word ptr [rdi + 0x1c]
0x18034bdd8  mov r14d, 2
0x18034bdde  mov word ptr [r12 + 0x10], ax
0x18034bde4  xor r12d, r12d
0x18034bde7  mov qword ptr [r15 + 0x6c0], r12
0x18034bdee  jmp 0x18034c0ef
0x18034bdf3  cmp dword ptr [rdi + 9], 0
0x18034bdf7  jne 0x18034beda
0x18034bdfd  cmp qword ptr [r15 + 0x6c0], 0x64
0x18034be05  jb 0x18034beda
0x18034be0b  movzx eax, word ptr [rdi + 0x2a]
0x18034be0f  mov word ptr [r12 + 0x12], ax
0x18034be15  xor eax, eax
0x18034be17  mov qword ptr [rsi + 0x108], rax
0x18034be1e  cmp byte ptr [rsi + 0x1401], al
0x18034be24  je 0x18034be5c
0x18034be26  mov rdx, qword ptr [rsi + 0x11f0]
0x18034be2d  mov rcx, rsi
0x18034be30  mov qword ptr [rsi + 0xc8], rdx
0x18034be37  call 0x18032fbe0
0x18034be3c  mov r14d, 4
0x18034be42  mov qword ptr [r15 + 0x6c0], 0
0x18034be4d  mov r8d, 5
0x18034be53  lea eax, [r14 - 2]
0x18034be57  jmp 0x18034c0d7
0x18034be5c  mov rdx, qword ptr [rdi + 0x5c]
0x18034be60  mov qword ptr [rsi + 0xc8], rdx
0x18034be67  test rdx, rdx
0x18034be6a  jns 0x18034be88
0x18034be6c  mov dword ptr [r12 + 0x14], 8
0x18034be75  mov r14d, r8d
0x18034be78  mov qword ptr [r15 + 0x6c0], rax
0x18034be7f  lea eax, [r8 - 2]
0x18034be83  jmp 0x18034c0d7
0x18034be88  mov rcx, rsi
0x18034be8b  call 0x18032fba0
0x18034be90  cmp byte ptr [rsi + 0xa0e], 0
0x18034be97  je 0x18034becf
0x18034be99  mov rcx, qword ptr [rdi + 0x48]
0x18034be9d  movabs rax, 0x19db1ded53e8000
0x18034bea7  sub rcx, rax
0x18034beaa  movabs rax, 0xd6bf94d5e57a42bd
0x18034beb4  imul rcx
0x18034beb7  add rdx, rcx
0x18034beba  sar rdx, 0x17
0x18034bebe  mov rax, rdx
0x18034bec1  shr rax, 0x3f
0x18034bec5  add rdx, rax
0x18034bec8  mov qword ptr [rsi + 0x1420], rdx
0x18034becf  mov r14d, 3
0x18034bed5  jmp 0x18034c0b9
0x18034beda  mov dword ptr [r12 + 0x14], 0x4e
0x18034bee3  cmp dword ptr [rdi + 9], 0x50001
0x18034beea  jne 0x18034bef5
0x18034beec  mov dword ptr [r12 + 0x14], 9
0x18034bef5  mov qword ptr [r15 + 0x6c0], 0
0x18034bf00  mov r14d, 6
0x18034bf06  mov rbx, qword ptr [rsi + 0x18]
0x18034bf0a  mov r9d, 3
0x18034bf10  mov r8b, 0x71
0x18034bf13  mov rcx, rsi
0x18034bf16  xor edi, edi
0x18034bf18  mov rdx, qword ptr [rbx + 0x6a0]
0x18034bf1f  call 0x18034c5a0
0x18034bf24  mov rax, qword ptr [rbx + 0x6a0]
0x18034bf2b  xor r9d, r9d
0x18034bf2e  mov r8d, 0x27
0x18034bf34  mov rcx, rsi
0x18034bf37  mov word ptr [rax + 0x24], di
0x18034bf3b  mov byte ptr [rax + 0x26], dil
0x18034bf3f  lea rax, [rsp + 0x40]
0x18034bf44  mov rbx, qword ptr [rsi + 0x18]
0x18034bf48  mov qword ptr [rsp + 0x20], rax
```

## D. 0x1803D76A0 region, 337 bytes (import thunk table, then helper at 0x1803D7780)
```
0x1803d76a0  jmp qword ptr [rip + 0x142d2]
0x1803d76a6  jmp qword ptr [rip + 0x142c4]
0x1803d76ac  jmp qword ptr [rip + 0x142b6]
0x1803d76b2  jmp qword ptr [rip + 0x142a8]
0x1803d76b8  jmp qword ptr [rip + 0x1429a]
0x1803d76be  jmp qword ptr [rip + 0x1428c]
0x1803d76c4  jmp qword ptr [rip + 0x1427e]
0x1803d76ca  jmp qword ptr [rip + 0x14270]
0x1803d76d0  jmp qword ptr [rip + 0x14262]
0x1803d76d6  jmp qword ptr [rip + 0x14254]
0x1803d76dc  jmp qword ptr [rip + 0x14246]
0x1803d76e2  jmp qword ptr [rip + 0x14238]
0x1803d76e8  jmp qword ptr [rip + 0x1422a]
0x1803d76ee  jmp qword ptr [rip + 0x1421c]
0x1803d76f4  jmp qword ptr [rip + 0x144ae]
0x1803d76fa  jmp qword ptr [rip + 0x14498]
0x1803d7700  jmp qword ptr [rip + 0x144ba]
0x1803d7706  jmp qword ptr [rip + 0x14494]
0x1803d770c  jmp qword ptr [rip + 0x1462e]
0x1803d7712  jmp qword ptr [rip + 0x14808]
0x1803d7718  jmp qword ptr [rip + 0x1480a]
0x1803d771e  jmp qword ptr [rip + 0x1455c]
0x1803d7724  jmp qword ptr [rip + 0x1454e]
0x1803d772a  jmp qword ptr [rip + 0x14460]
0x1803d7730  jmp qword ptr [rip + 0x14662]
0x1803d7736  jmp qword ptr [rip + 0x14654]
0x1803d773c  jmp qword ptr [rip + 0x14646]
0x1803d7742  jmp qword ptr [rip + 0x14638]
0x1803d7748  jmp qword ptr [rip + 0x1462a]
0x1803d774e  jmp qword ptr [rip + 0x1461c]
0x1803d7754  jmp qword ptr [rip + 0x1460e]
0x1803d775a  jmp qword ptr [rip + 0x145f8]
0x1803d7760  jmp qword ptr [rip + 0x145ea]
0x1803d7766  jmp qword ptr [rip + 0x145bc]
0x1803d776c  jmp qword ptr [rip + 0x147e6]
0x1803d7772  int3
0x1803d7773  int3
0x1803d7774  int3
0x1803d7775  int3
0x1803d7776  int3
0x1803d7777  int3
0x1803d7778  int3
0x1803d7779  int3
0x1803d777a  int3
0x1803d777b  int3
0x1803d777c  int3
0x1803d777d  int3
0x1803d777e  int3
0x1803d777f  int3
0x1803d7780  mov qword ptr [rsp + 8], rbx
0x1803d7785  push rdi
0x1803d7786  sub rsp, 0x30
0x1803d778a  mov rdi, rcx
0x1803d778d  mov rbx, rdx
0x1803d7790  lea rcx, [rsp + 0x20]
0x1803d7795  call 0x180374450
0x1803d779a  mov r8d, 2
0x1803d77a0  lea rcx, [rsp + 0x20]
0x1803d77a5  mov rdx, rbx
0x1803d77a8  call 0x1803776d0
0x1803d77ad  mov ebx, eax
0x1803d77af  test eax, eax
0x1803d77b1  jne 0x1803d77da
0x1803d77b3  mov edx, 2
0x1803d77b8  mov rcx, rdi
0x1803d77bb  call 0x180370e70
0x1803d77c0  test eax, eax
0x1803d77c2  js 0x1803d77d5
0x1803d77c4  lea rdx, [rsp + 0x20]
0x1803d77c9  mov rcx, rdi
0x1803d77cc  call 0x180370ec0
0x1803d77d1  test eax, eax
0x1803d77d3  jle 0x1803d77da
0x1803d77d5  mov ebx, 0xffffcf80
0x1803d77da  lea rcx, [rsp + 0x20]
0x1803d77df  call 0x180373770
0x1803d77e4  mov eax, ebx
0x1803d77e6  mov rbx, qword ptr [rsp + 0x40]
0x1803d77eb  add rsp, 0x30
0x1803d77ef  pop rdi
0x1803d77f0  ret
```

## E. getOpLength 0x180159ED0 (first 30 lines)
```
0x180159ed0  add ecx, -7
0x180159ed3  cmp ecx, 0x57
0x180159ed6  ja 0x180159efc
0x180159ed8  movsxd rax, ecx
0x180159edb  lea rdx, [rip - 0x159ee2]
0x180159ee2  movzx eax, byte ptr [rdx + rax + 0x159f0c]
0x180159eea  mov ecx, dword ptr [rdx + rax*4 + 0x159f04]
0x180159ef1  add rcx, rdx
0x180159ef4  jmp rcx
0x180159ef6  mov eax, 2
0x180159efb  ret
0x180159efc  mov eax, 1
0x180159f01  ret
0x180159f02  nop
0x180159f04  neg byte ptr [rsi - 0x6103ffeb]
0x180159f0a  adc eax, 0x1000000
0x180159f0f  add dword ptr [rcx], eax
0x180159f11  add byte ptr [rcx], al
0x180159f13  add dword ptr [rax], eax
0x180159f15  add byte ptr [rcx], al
0x180159f17  add dword ptr [rcx], eax
0x180159f19  add byte ptr [rcx], al
0x180159f1b  add dword ptr [rcx], eax
0x180159f1d  add dword ptr [rcx], eax
0x180159f1f  add dword ptr [rax], eax
0x180159f21  add byte ptr [rax], al
0x180159f23  add byte ptr [rax], al
0x180159f25  add byte ptr [rcx], al
```

## F. Encoder loop 0x1802C9AC0 (RobloxEncoder vftable slot 1, through ret)
```
0x1802c9ac0  test r8, r8
0x1802c9ac3  je 0x1802c9afb
0x1802c9ac5  push rbx
0x1802c9ac6  sub rsp, 0x20
0x1802c9aca  mov rbx, rdx
0x1802c9acd  xor r9d, r9d
0x1802c9ad0  movzx r10d, byte ptr [rbx + r9*4]
0x1802c9ad5  mov ecx, r10d
0x1802c9ad8  mov r11d, r9d
0x1802c9adb  call 0x180159ed0
0x1802c9ae0  imul ecx, r10d, 0xe3
0x1802c9ae7  add r9d, eax
0x1802c9aea  mov eax, r9d
0x1802c9aed  mov byte ptr [rbx + r11*4], cl
0x1802c9af1  cmp rax, r8
0x1802c9af4  jb 0x1802c9ad0
```
