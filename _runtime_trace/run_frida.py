#!/usr/bin/env python3
"""
run_frida.py -- attach frida to a PID with inject-trace.js, log messages to a file.

Usage: python run_frida.py <PID> <log_path>
"""
import frida
import sys
import time
import pathlib

pid = int(sys.argv[1])
log_path = pathlib.Path(sys.argv[2])
script_path = pathlib.Path(__file__).parent / 'inject-trace.js'

log_path.parent.mkdir(parents=True, exist_ok=True)
log_file = log_path.open('w', buffering=1, encoding='utf-8')

def on_message(message, data):
    ts = time.strftime('%H:%M:%S')
    if message.get('type') == 'error':
        line = '[%s] ERROR: %s' % (ts, message.get('stack') or message.get('description') or message)
    elif message.get('type') == 'send':
        line = '[%s] SEND: %s' % (ts, message.get('payload'))
    else:
        line = '[%s] %s' % (ts, message)
    print(line, flush=True)
    log_file.write(line + '\n')

print('attaching to pid %d ...' % pid, flush=True)
session = frida.attach(pid)
# Enable child-gating if any sub-process spawns
# session.enable_child_gating()  # not needed for passive observation

script_src = script_path.read_text(encoding='utf-8')
script = session.create_script(script_src)
script.on('message', on_message)
script.load()

print('attached. script loaded.', flush=True)
log_file.write('=== attached pid=%d script=%s ===\n' % (pid, script_path.name))

# Keep alive. On Ctrl-C, detach.
try:
    while True:
        time.sleep(1)
except KeyboardInterrupt:
    pass
finally:
    try:
        script.unload()
    except Exception:
        pass
    try:
        session.detach()
    except Exception:
        pass
    log_file.close()
