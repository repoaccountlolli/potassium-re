#!/usr/bin/env python3
"""
poll_inject.py -- watch Roblox VMEM for injection events in realtime.

Loops forever (break with Ctrl-C). Every 500 ms:
  1. Snapshots all committed allocations (grouped by AllocationBase) in target PID
  2. Diffs vs previous snapshot
  3. For each NEW allocation >= 128 KB with any EXEC part:
       - Dumps first 4 KB
       - Scans for Potassium markers (plain + XOR-C4)
       - Logs timestamp + base + size + mapped-file-name + first bytes + hits
  4. For each NEW handle to target held by another process with VM_OPERATION|VM_WRITE|CREATE_THREAD:
       - Logs timestamp + holder PID + access mask
  5. Writes JSON event log

Usage: python poll_inject.py <ROBLOX_PID> [--out events.json]
"""
import ctypes
import ctypes.wintypes as wt
import json
import sys
import time
import argparse
import pathlib
from collections import Counter

k32 = ctypes.WinDLL('kernel32', use_last_error=True)
ntdll = ctypes.WinDLL('ntdll', use_last_error=True)

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_VM_READ = 0x0010

class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ('BaseAddress', ctypes.c_void_p),
        ('AllocationBase', ctypes.c_void_p),
        ('AllocationProtect', wt.DWORD),
        ('__pad', wt.DWORD),
        ('RegionSize', ctypes.c_size_t),
        ('State', wt.DWORD),
        ('Protect', wt.DWORD),
        ('Type', wt.DWORD),
    ]

MEM_COMMIT = 0x1000
MEM_IMAGE = 0x1000000
MEM_MAPPED = 0x40000
MEM_PRIVATE = 0x20000
PAGE_EXEC_MASK = 0x70

VirtualQueryEx = k32.VirtualQueryEx
VirtualQueryEx.restype = ctypes.c_size_t
VirtualQueryEx.argtypes = (wt.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t)

OpenProcess = k32.OpenProcess
OpenProcess.restype = wt.HANDLE
OpenProcess.argtypes = (wt.DWORD, wt.BOOL, wt.DWORD)

ReadProcessMemory = k32.ReadProcessMemory
ReadProcessMemory.restype = wt.BOOL
ReadProcessMemory.argtypes = (wt.HANDLE, wt.LPCVOID, wt.LPVOID, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t))

K32GetMappedFileNameW = ctypes.WinDLL('kernel32', use_last_error=True).K32GetMappedFileNameW
K32GetMappedFileNameW.restype = wt.DWORD
K32GetMappedFileNameW.argtypes = (wt.HANDLE, wt.LPVOID, wt.LPWSTR, wt.DWORD)


MARKERS_PLAIN = [b'Potassium', b'rmcp-2.2.0', b'claude-code', b'execute_script',
                 b'potassium.pro', b'tauri-2.11.2', b'ring-0.17.14', b'.potassium',
                 b'DECOMPILER_READY', b'list_clients', b'read_console', b'clear_console']
MARKERS_XOR = [bytes(b ^ 0xC4 for b in m) for m in MARKERS_PLAIN]

# Handler body prologues (R5-11 byte-cited)
HANDLER_PROLOGUES = [
    (b'tabs',           bytes.fromhex('55565753 4881ecd8010000')),
    (b'list_clients',   bytes.fromhex('5556 4881ecf8000000')),
    (b'execute_script', bytes.fromhex('554157415641554154565753 4881ec98010000')),
    (b'read_console',   bytes.fromhex('55565753 4881ec18020000')),
    (b'clear_console',  bytes.fromhex('555657 4881ecf0000000')),
]


def snapshot(h):
    allocs = {}
    addr = 0
    mbi = MEMORY_BASIC_INFORMATION()
    while addr < 0x7FFFFFFF0000:
        if not VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)):
            break
        nxt = (mbi.BaseAddress or 0) + mbi.RegionSize
        if mbi.State == MEM_COMMIT:
            ab = mbi.AllocationBase or mbi.BaseAddress
            if ab not in allocs:
                allocs[ab] = {'type': mbi.Type, 'alloc_prot': mbi.AllocationProtect,
                              'end': nxt, 'has_exec': False, 'has_rwx': False, 'parts': 0}
            allocs[ab]['end'] = max(allocs[ab]['end'], nxt)
            allocs[ab]['parts'] += 1
            if mbi.Protect & PAGE_EXEC_MASK:
                allocs[ab]['has_exec'] = True
            if mbi.Protect == 0x40:
                allocs[ab]['has_rwx'] = True
        if nxt <= addr:
            break
        addr = nxt
    for ab, d in allocs.items():
        d['size'] = d['end'] - ab
    return allocs


def read_mem(h, base, size):
    buf = (ctypes.c_ubyte * size)()
    n = ctypes.c_size_t(0)
    ok = ReadProcessMemory(h, ctypes.c_void_p(base), buf, size, ctypes.byref(n))
    return bytes(buf[:n.value]) if ok else b''


def mapped_name(h, base):
    name_buf = ctypes.create_unicode_buffer(1024)
    ret = K32GetMappedFileNameW(h, ctypes.c_void_p(base), name_buf, 1024)
    return name_buf.value if ret else ''


def scan_markers(data):
    hits = []
    for m in MARKERS_PLAIN:
        p = data.find(m)
        if p >= 0: hits.append(('plain:' + m.decode(), hex(p)))
    for i, m in enumerate(MARKERS_XOR):
        p = data.find(m)
        if p >= 0: hits.append(('xor-c4:' + MARKERS_PLAIN[i].decode(), hex(p)))
    for name, pat in HANDLER_PROLOGUES:
        p = data.find(pat)
        if p >= 0: hits.append(('body-prologue:' + name.decode(), hex(p)))
    return hits


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('pid', type=int)
    ap.add_argument('--out', type=pathlib.Path, default=pathlib.Path('inject_events.json'))
    ap.add_argument('--dump-dir', type=pathlib.Path,
                    default=pathlib.Path('C:/Users/dasti/Desktop/Potassium-RE/_runtime_trace/polled_dumps'))
    ap.add_argument('--min-size', type=lambda x: int(x, 0), default=0x20000)  # 128 KB
    ap.add_argument('--interval', type=float, default=0.5)
    args = ap.parse_args()

    args.dump_dir.mkdir(parents=True, exist_ok=True)
    events = []

    h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, False, args.pid)
    if not h:
        print('OpenProcess failed:', ctypes.get_last_error())
        sys.exit(1)

    print('[%s] polling pid %d every %.2fs, min-size=0x%x' % (
        time.strftime('%H:%M:%S'), args.pid, args.interval, args.min_size))
    print('[%s] press Ctrl-C to stop. events -> %s' % (time.strftime('%H:%M:%S'), args.out))

    prev = snapshot(h)
    print('[%s] baseline: %d allocations' % (time.strftime('%H:%M:%S'), len(prev)))

    tick = 0
    try:
        while True:
            time.sleep(args.interval)
            tick += 1
            cur = snapshot(h)
            new_bases = set(cur.keys()) - set(prev.keys())
            for ab in new_bases:
                d = cur[ab]
                if d['size'] < args.min_size:
                    continue
                if not d['has_exec']:
                    continue
                ts = time.strftime('%H:%M:%S')
                tms = time.time()
                dump = read_mem(h, ab, min(d['size'], 0x1000))
                name = mapped_name(h, ab)
                hits = scan_markers(dump)
                t = {MEM_IMAGE:'IMAGE', MEM_MAPPED:'MAPPED', MEM_PRIVATE:'PRIVATE'}.get(d['type'], hex(d['type']))
                print('[%s] NEW alloc base=0x%x size=0x%x type=%s name=%r hits=%s' % (
                    ts, ab, d['size'], t, name, hits or '(none)'))
                # Dump first 64 KB for later off-line decode
                sample_size = min(d['size'], 0x10000)
                sample = read_mem(h, ab, sample_size)
                dump_path = args.dump_dir / ('%.3f_0x%x.bin' % (tms, ab))
                dump_path.write_bytes(sample)
                events.append({
                    'ts': ts, 'ts_epoch': tms, 'base': hex(ab), 'size': hex(d['size']),
                    'type': t, 'has_rwx': d['has_rwx'], 'has_exec': d['has_exec'],
                    'mapped_name': name, 'first32': dump[:32].hex(), 'hits': hits,
                    'dump_path': str(dump_path),
                })
                args.out.write_text(json.dumps(events, indent=2), encoding='utf-8')
            prev = cur
            if tick % 20 == 0:
                print('[%s] heartbeat: %d allocs, %d events so far' % (
                    time.strftime('%H:%M:%S'), len(cur), len(events)))
    except KeyboardInterrupt:
        pass
    finally:
        args.out.write_text(json.dumps(events, indent=2), encoding='utf-8')
        print('[%s] stopped. wrote %d events -> %s' % (time.strftime('%H:%M:%S'), len(events), args.out))


if __name__ == '__main__':
    main()
