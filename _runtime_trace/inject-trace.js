// inject-trace.js
// Frida hook for outer Potassium.exe + Decompiler.exe.
// Catches every process-creation, memory-write, remote-thread, section-map,
// library-load primitive. Each hit logs API name, args, and the top of the
// call stack. Timestamps are ms from script load.
//
// Attach:   frida -N -l inject-trace.js -p <PID>
// Attach:   frida -N -l inject-trace.js -p <PID> -o inject-trace-<name>.log
//
// Target scope: PROCESSES OUTSIDE Hyperion only (outer Potassium.exe or Decompiler.exe).
// Do NOT attach to RobloxPlayerBeta.exe -- Hyperion will detect frida-agent injection.

'use strict';

const T0 = Date.now();

function ts() {
    return ((Date.now() - T0) / 1000).toFixed(3) + 's';
}

function stack(ctx) {
    try {
        return Thread.backtrace(ctx, Backtracer.ACCURATE)
            .slice(0, 8)
            .map(DebugSymbol.fromAddress)
            .map((s) => s.toString())
            .join('\n    ');
    } catch (e) {
        return '<stack unavailable: ' + e + '>';
    }
}

function log(tag, msg, ctx) {
    console.log('[' + ts() + '] ' + tag + ' ' + msg);
    if (ctx) {
        console.log('    ' + stack(ctx));
    }
}

function addr(p) {
    return p === null || p.isNull() ? '0x0' : p.toString();
}

function readU(p) {
    try { return p.isNull() ? '<null>' : p.readUtf16String(); } catch (e) { return '<?>'; }
}

function readA(p) {
    try { return p.isNull() ? '<null>' : p.readCString(); } catch (e) { return '<?>'; }
}

// --- process creation --------------------------------------------------------

const hookCreateProcess = (name, isW) => {
    const f = Module.findExportByName('kernel32.dll', name);
    if (!f) { console.log('  skip ' + name + ' (not found)'); return; }
    Interceptor.attach(f, {
        onEnter(args) {
            // CreateProcessW/A(lpApplicationName, lpCommandLine, ..., dwCreationFlags, ...)
            this.app = isW ? readU(args[0]) : readA(args[0]);
            this.cmd = isW ? readU(args[1]) : readA(args[1]);
            this.flags = args[6].toInt32();
            log('EVENT', name + ' app=' + JSON.stringify(this.app) + ' cmd=' + JSON.stringify(this.cmd) +
                ' flags=0x' + this.flags.toString(16), this.context);
        },
        onLeave(retval) {
            log('     ', name + ' -> ' + retval.toInt32());
        }
    });
    console.log('  hook ' + name);
};
hookCreateProcess('CreateProcessW', true);
hookCreateProcess('CreateProcessA', false);

// --- remote thread -----------------------------------------------------------

const hookRemoteThread = (lib, name) => {
    const f = Module.findExportByName(lib, name);
    if (!f) { console.log('  skip ' + lib + '!' + name); return; }
    Interceptor.attach(f, {
        onEnter(args) {
            this.hProc = args[0];
            this.startAddr = args[2];
            this.param = args[3];
            log('INJECT', name + ' hProc=' + addr(this.hProc) + ' start=' + addr(this.startAddr) +
                ' param=' + addr(this.param), this.context);
        },
        onLeave(retval) {
            log('      ', name + ' -> ' + addr(retval));
        }
    });
    console.log('  hook ' + lib + '!' + name);
};
hookRemoteThread('kernel32.dll', 'CreateRemoteThread');
hookRemoteThread('kernel32.dll', 'CreateRemoteThreadEx');
hookRemoteThread('ntdll.dll', 'NtCreateThread');
hookRemoteThread('ntdll.dll', 'NtCreateThreadEx');
hookRemoteThread('ntdll.dll', 'RtlCreateUserThread');

// --- memory write ------------------------------------------------------------

const hookMemWrite = (lib, name) => {
    const f = Module.findExportByName(lib, name);
    if (!f) { console.log('  skip ' + lib + '!' + name); return; }
    Interceptor.attach(f, {
        onEnter(args) {
            // NtWriteVirtualMemory: ProcessHandle, BaseAddress, Buffer, BufferSize, Written
            // WriteProcessMemory:   hProcess, BaseAddress, Buffer, nSize, Written
            this.hProc = args[0];
            this.base = args[1];
            this.size = args[3].toInt32 ? args[3].toInt32() : args[3];
            log('WRITE', name + ' hProc=' + addr(this.hProc) + ' base=' + addr(this.base) +
                ' size=0x' + Number(this.size).toString(16), this.context);
        }
    });
    console.log('  hook ' + lib + '!' + name);
};
hookMemWrite('kernel32.dll', 'WriteProcessMemory');
hookMemWrite('ntdll.dll', 'NtWriteVirtualMemory');

// --- virtual alloc in another process ---------------------------------------

const hookAllocEx = (lib, name) => {
    const f = Module.findExportByName(lib, name);
    if (!f) { console.log('  skip ' + lib + '!' + name); return; }
    Interceptor.attach(f, {
        onEnter(args) {
            // VirtualAllocEx: hProcess, lpAddress, dwSize, flAllocationType, flProtect
            // NtAllocateVirtualMemory: ProcessHandle, *BaseAddress, ZeroBits, *RegionSize, Type, Protect
            this.hProc = args[0];
            log('ALLOC', name + ' hProc=' + addr(this.hProc), this.context);
        }
    });
    console.log('  hook ' + lib + '!' + name);
};
hookAllocEx('kernel32.dll', 'VirtualAllocEx');
hookAllocEx('kernel32.dll', 'VirtualAllocExNuma');
hookAllocEx('ntdll.dll', 'NtAllocateVirtualMemory');
hookAllocEx('ntdll.dll', 'NtAllocateVirtualMemoryEx');

// --- section map into another process ---------------------------------------

{
    const f = Module.findExportByName('ntdll.dll', 'NtMapViewOfSection');
    if (f) {
        Interceptor.attach(f, {
            onEnter(args) {
                // SectionHandle, ProcessHandle, *BaseAddress, ZeroBits, CommitSize,
                // SectionOffset, ViewSize, InheritDisposition, AllocationType, Win32Protect
                this.hProc = args[1];
                this.protect = args[9].toInt32 ? args[9].toInt32() : args[9];
                log('MAP', 'NtMapViewOfSection hProc=' + addr(this.hProc) +
                    ' protect=0x' + Number(this.protect).toString(16), this.context);
            }
        });
        console.log('  hook ntdll!NtMapViewOfSection');
    }
}

// --- process open (target selection) ----------------------------------------

{
    const f = Module.findExportByName('kernel32.dll', 'OpenProcess');
    if (f) {
        Interceptor.attach(f, {
            onEnter(args) {
                this.access = args[0].toInt32();
                this.pid = args[2].toInt32();
                // Full-write access mask hints at injection target.
                const want = this.access & 0x1F0FFF; // STANDARD_RIGHTS_REQUIRED | PROCESS_ALL_ACCESS bits
                if (want & 0x0002 /* VM_OPERATION */ ||
                    want & 0x0008 /* VM_WRITE */ ||
                    want & 0x0020 /* CREATE_THREAD */ ||
                    want & 0x0400 /* QUERY_INFORMATION */) {
                    log('OPEN', 'OpenProcess pid=' + this.pid + ' access=0x' + this.access.toString(16), this.context);
                }
            },
            onLeave(retval) {
                // noop
            }
        });
        console.log('  hook kernel32!OpenProcess');
    }
}

// --- library load ------------------------------------------------------------

const hookLoadLib = (name, isW, isEx) => {
    const f = Module.findExportByName('kernel32.dll', name);
    if (!f) { console.log('  skip ' + name); return; }
    Interceptor.attach(f, {
        onEnter(args) {
            this.lib = isW ? readU(args[0]) : readA(args[0]);
            log('LOAD', name + ' ' + JSON.stringify(this.lib), this.context);
        }
    });
    console.log('  hook ' + name);
};
hookLoadLib('LoadLibraryW', true, false);
hookLoadLib('LoadLibraryA', false, false);
hookLoadLib('LoadLibraryExW', true, true);
hookLoadLib('LoadLibraryExA', false, true);

// --- NtCreateSection (shellcode staging) ------------------------------------

{
    const f = Module.findExportByName('ntdll.dll', 'NtCreateSection');
    if (f) {
        Interceptor.attach(f, {
            onEnter(args) {
                // SectionHandle, DesiredAccess, ObjectAttributes, MaxSize, SectionPageProtection, AllocationAttributes, FileHandle
                this.prot = args[4].toInt32();
                this.alloc = args[5].toInt32();
                this.file = args[6];
                log('SECT', 'NtCreateSection prot=0x' + this.prot.toString(16) +
                    ' alloc=0x' + this.alloc.toString(16) +
                    ' file=' + addr(this.file), this.context);
            }
        });
        console.log('  hook ntdll!NtCreateSection');
    }
}

// --- NtProtectVirtualMemory (RWX staging) -----------------------------------

{
    const f = Module.findExportByName('ntdll.dll', 'NtProtectVirtualMemory');
    if (f) {
        Interceptor.attach(f, {
            onEnter(args) {
                // ProcessHandle, *BaseAddress, *RegionSize, NewProtect, OldProtect
                this.hProc = args[0];
                this.newProt = args[3].toInt32 ? args[3].toInt32() : args[3];
                if ((Number(this.newProt) & 0xF0) !== 0) {
                    // protect >= 0x10 includes RX/RWX candidates
                    log('PROT', 'NtProtectVirtualMemory hProc=' + addr(this.hProc) +
                        ' newProtect=0x' + Number(this.newProt).toString(16), this.context);
                }
            }
        });
        console.log('  hook ntdll!NtProtectVirtualMemory');
    }
}

// --- CreateFileMapping (PE-as-section injection) ----------------------------

{
    const f = Module.findExportByName('kernel32.dll', 'CreateFileMappingW');
    if (f) {
        Interceptor.attach(f, {
            onEnter(args) {
                this.hFile = args[0];
                this.prot = args[3].toInt32();
                this.sizeHi = args[4].toInt32();
                this.sizeLo = args[5].toInt32();
                this.name = readU(args[6]);
                log('FMAP', 'CreateFileMappingW file=' + addr(this.hFile) +
                    ' prot=0x' + this.prot.toString(16) +
                    ' size=0x' + this.sizeHi.toString(16) + this.sizeLo.toString(16) +
                    ' name=' + JSON.stringify(this.name), this.context);
            }
        });
        console.log('  hook kernel32!CreateFileMappingW');
    }
}

console.log('[inject-trace] armed @ T0=' + T0 + ' pid=' + Process.id + ' arch=' + Process.arch);
