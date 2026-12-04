#!/usr/bin/env python3
"""
dump-peb.py -- external PEB + LDR walk of a target process.

Opens the target with PROCESS_QUERY_LIMITED_INFORMATION + PROCESS_VM_READ only
(passive, matches writer-167 "salo hijack" survival pattern). Reads the PEB,
walks the three LDR lists, and emits one JSON record per loaded module with:
  - DllBase, SizeOfImage
  - FullDllName, BaseDllName
  - LoadReason, LoadCount
  - TimeDateStamp (first-8 header read via extra ReadProcessMemory)
  - whether the module is reachable from each of the three LDR lists
Hyperion unlinks itself from the InLoad list but typically stays in the
InMemoryOrder list; a present-in-InMemoryOrder + absent-from-InLoad module is
the classic unlinked-injection signature.

Usage: python dump-peb.py <PID> [--out <file.json>]
"""

import ctypes
import ctypes.wintypes as wt
import json
import sys
import argparse
from pathlib import Path

NTSTATUS = ctypes.c_long

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_VM_READ = 0x0010

ProcessBasicInformation = 0

ntdll = ctypes.WinDLL('ntdll', use_last_error=True)
k32 = ctypes.WinDLL('kernel32', use_last_error=True)

OpenProcess = k32.OpenProcess
OpenProcess.restype = wt.HANDLE
OpenProcess.argtypes = (wt.DWORD, wt.BOOL, wt.DWORD)

ReadProcessMemory = k32.ReadProcessMemory
ReadProcessMemory.restype = wt.BOOL
ReadProcessMemory.argtypes = (wt.HANDLE, wt.LPCVOID, wt.LPVOID, ctypes.c_size_t,
                              ctypes.POINTER(ctypes.c_size_t))

CloseHandle = k32.CloseHandle
CloseHandle.restype = wt.BOOL
CloseHandle.argtypes = (wt.HANDLE,)

class PROCESS_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ('ExitStatus', NTSTATUS),
        ('PebBaseAddress', ctypes.c_void_p),
        ('AffinityMask', ctypes.c_void_p),
        ('BasePriority', ctypes.c_long),
        ('UniqueProcessId', ctypes.c_void_p),
        ('InheritedFromUniqueProcessId', ctypes.c_void_p),
    ]

NtQueryInformationProcess = ntdll.NtQueryInformationProcess
NtQueryInformationProcess.restype = NTSTATUS
NtQueryInformationProcess.argtypes = (wt.HANDLE, ctypes.c_long,
                                      ctypes.c_void_p, wt.ULONG,
                                      ctypes.POINTER(wt.ULONG))


def read_mem(hProc, addr, size):
    buf = (ctypes.c_ubyte * size)()
    n = ctypes.c_size_t(0)
    ok = ReadProcessMemory(hProc, ctypes.c_void_p(addr), buf, size, ctypes.byref(n))
    if not ok or n.value != size:
        return None
    return bytes(buf)


def read_u64(hProc, addr):
    b = read_mem(hProc, addr, 8)
    return int.from_bytes(b, 'little') if b else None


def read_u32(hProc, addr):
    b = read_mem(hProc, addr, 4)
    return int.from_bytes(b, 'little') if b else None


def read_u16(hProc, addr):
    b = read_mem(hProc, addr, 2)
    return int.from_bytes(b, 'little') if b else None


def read_unicode_string(hProc, addr):
    # UNICODE_STRING: USHORT Length, USHORT MaximumLength, PWSTR Buffer
    b = read_mem(hProc, addr, 16)
    if not b:
        return None
    length = int.from_bytes(b[0:2], 'little')
    buf_addr = int.from_bytes(b[8:16], 'little')
    if length == 0 or buf_addr == 0:
        return ''
    raw = read_mem(hProc, buf_addr, length)
    if not raw:
        return None
    try:
        return raw.decode('utf-16-le', errors='replace')
    except Exception:
        return None


# LDR_DATA_TABLE_ENTRY offsets (Win10/11 x64)
#   0x00: InLoadOrderLinks       (LIST_ENTRY)
#   0x10: InMemoryOrderLinks     (LIST_ENTRY)
#   0x20: InInitializationOrderLinks (LIST_ENTRY)
#   0x30: DllBase
#   0x38: EntryPoint
#   0x40: SizeOfImage
#   0x48: FullDllName            (UNICODE_STRING, 16 B)
#   0x58: BaseDllName            (UNICODE_STRING, 16 B)
#   0x68: FlagGroup / Flags
#   0x6C: ObsoleteLoadCount
#   0x6E: TlsIndex
#   0x70: HashLinks              (LIST_ENTRY)
#   0x80: TimeDateStamp
#   0xC8: ParentDllBase (Win10+)

def walk_list(hProc, head_addr, link_offset, max_entries=512):
    """Walk a LDR linked list. head_addr is the LIST_ENTRY at the head.
       link_offset is the offset of that LIST_ENTRY inside LDR_DATA_TABLE_ENTRY."""
    out = []
    head = head_addr
    flink = read_u64(hProc, head)
    if flink is None:
        return out
    seen = set()
    cur = flink
    while cur and cur != head and cur not in seen and len(out) < max_entries:
        seen.add(cur)
        entry_base = cur - link_offset
        dll_base = read_u64(hProc, entry_base + 0x30)
        size = read_u32(hProc, entry_base + 0x40)
        full = read_unicode_string(hProc, entry_base + 0x48)
        base_n = read_unicode_string(hProc, entry_base + 0x58)
        load_count = read_u16(hProc, entry_base + 0x6C)
        tds = read_u32(hProc, entry_base + 0x80)
        out.append({
            'entry': hex(entry_base),
            'DllBase': hex(dll_base) if dll_base else None,
            'SizeOfImage': hex(size) if size else None,
            'FullDllName': full,
            'BaseDllName': base_n,
            'LoadCount': load_count,
            'TimeDateStamp': hex(tds) if tds else None,
        })
        nxt = read_u64(hProc, cur)
        cur = nxt
    return out


def dump_peb(pid):
    hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, False, pid)
    if not hProc:
        raise OSError('OpenProcess failed: %d' % ctypes.get_last_error())

    pbi = PROCESS_BASIC_INFORMATION()
    retlen = wt.ULONG(0)
    rc = NtQueryInformationProcess(hProc, ProcessBasicInformation,
                                   ctypes.byref(pbi), ctypes.sizeof(pbi),
                                   ctypes.byref(retlen))
    if rc != 0:
        CloseHandle(hProc)
        raise OSError('NtQueryInformationProcess failed: 0x%08x' % (rc & 0xFFFFFFFF))

    peb = pbi.PebBaseAddress
    # PEB.Ldr at +0x18
    ldr = read_u64(hProc, peb + 0x18)
    if not ldr:
        CloseHandle(hProc)
        raise RuntimeError('cannot read PEB.Ldr')

    # PEB_LDR_DATA head offsets (x64):
    #   0x10: InLoadOrderModuleList       (LIST_ENTRY)
    #   0x20: InMemoryOrderModuleList     (LIST_ENTRY)
    #   0x30: InInitializationOrderModuleList (LIST_ENTRY)
    in_load = walk_list(hProc, ldr + 0x10, 0x00)
    in_mem = walk_list(hProc, ldr + 0x20, 0x10)
    in_init = walk_list(hProc, ldr + 0x30, 0x20)

    # Build a union keyed by DllBase.
    union = {}
    def add(lst, which):
        for e in lst:
            key = e['DllBase'] or ('noB:' + (e['FullDllName'] or ''))
            if key not in union:
                union[key] = {
                    'DllBase': e['DllBase'],
                    'SizeOfImage': e['SizeOfImage'],
                    'FullDllName': e['FullDllName'],
                    'BaseDllName': e['BaseDllName'],
                    'LoadCount': e['LoadCount'],
                    'TimeDateStamp': e['TimeDateStamp'],
                    'inLoad': False,
                    'inMem': False,
                    'inInit': False,
                }
            union[key][which] = True
    add(in_load, 'inLoad')
    add(in_mem, 'inMem')
    add(in_init, 'inInit')

    CloseHandle(hProc)

    modules = list(union.values())

    # Flag unlinked candidates: in InMemory or InInit, NOT in InLoad.
    for m in modules:
        m['unlinked'] = (m['inMem'] or m['inInit']) and not m['inLoad']

    return {
        'pid': pid,
        'peb': hex(peb),
        'ldr': hex(ldr),
        'counts': {'inLoad': len(in_load), 'inMem': len(in_mem), 'inInit': len(in_init)},
        'modules': sorted(modules, key=lambda m: int(m['DllBase'] or '0', 16)),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('pid', type=int)
    ap.add_argument('--out', type=Path, default=None)
    args = ap.parse_args()

    data = dump_peb(args.pid)
    j = json.dumps(data, indent=2)
    if args.out:
        args.out.write_text(j, encoding='utf-8')
        print('wrote %d modules -> %s' % (len(data['modules']), args.out))
    else:
        print(j)

    # Headline: unlinked candidates
    unlinked = [m for m in data['modules'] if m['unlinked']]
    print('\n--- unlinked candidates: %d ---' % len(unlinked))
    for m in unlinked:
        print('  %s %s size=%s  load=%s mem=%s init=%s' %
              (m['DllBase'], m['BaseDllName'] or '<?>', m['SizeOfImage'],
               m['inLoad'], m['inMem'], m['inInit']))

    # Headline: modules in a non-standard path
    for m in data['modules']:
        full = (m['FullDllName'] or '').lower()
        if 'potassium' in full or 'frida' in full or 'hyperion' in full:
            print('HIT: %s  DllBase=%s' % (m['FullDllName'], m['DllBase']))


if __name__ == '__main__':
    main()
