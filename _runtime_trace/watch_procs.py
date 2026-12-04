#!/usr/bin/env python3
"""
watch_procs.py -- poll process list every 500ms, log new PIDs with full cmdline.
"""
import time
import json
import subprocess
import pathlib
import sys

out_path = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path('proc_events.json')
log_path = out_path.with_suffix('.log')
events = []

def snapshot():
    ps = subprocess.run(
        ['powershell','-NoProfile','-Command',
         "Get-CimInstance Win32_Process | Select-Object ProcessId, Name, CommandLine, ParentProcessId, CreationDate | ConvertTo-Json -Compress"],
        capture_output=True, text=True, timeout=10
    )
    try:
        arr = json.loads(ps.stdout)
        if isinstance(arr, dict): arr = [arr]
        return {p['ProcessId']: p for p in arr}
    except Exception as e:
        return {}

prev = snapshot()
print('[%s] baseline: %d procs' % (time.strftime('%H:%M:%S'), len(prev)), flush=True)

try:
    while True:
        time.sleep(0.5)
        cur = snapshot()
        for pid in set(cur) - set(prev):
            p = cur[pid]
            ts = time.strftime('%H:%M:%S')
            line = '[%s] NEW pid=%d parent=%s name=%s cmd=%s' % (
                ts, pid, p.get('ParentProcessId'), p.get('Name'),
                (p.get('CommandLine') or '')[:300])
            print(line, flush=True)
            with log_path.open('a', encoding='utf-8') as f:
                f.write(line + '\n')
            events.append({'ts': ts, 'ts_epoch': time.time(), **p})
            out_path.write_text(json.dumps(events, indent=2), encoding='utf-8')
        for pid in set(prev) - set(cur):
            p = prev[pid]
            ts = time.strftime('%H:%M:%S')
            line = '[%s] DEAD pid=%d name=%s' % (ts, pid, p.get('Name'))
            print(line, flush=True)
            with log_path.open('a', encoding='utf-8') as f:
                f.write(line + '\n')
        prev = cur
except KeyboardInterrupt:
    pass
