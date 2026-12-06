#!/usr/bin/env python3
"""vxdjmpcheck.py file.obj...: Open Watcom port check for the VxD.

Every VMM service call (int 20h + service dword) must stay inside one of the naked wrapper functions of
vxd/watcom/vxdwraps.cpp. Those wrappers end in a VMM *jump* (the service returns straight to the wrapper's
caller) or in "ret", so an inlined copy inside another function would get no arguments and return past that
function. Watcom's -ox inlines static functions; this check catches any such copy in the wdis disassembly.
Exit code 1 if an int 20h is found anywhere else."""
import re, subprocess, sys, os
WDIS = os.path.join(os.environ.get('WATCOM', '/home/claude/ow'), 'binl64', 'wdis')
WRAPPERS = ('_HeapAllocate', '_HeapFree', '_HeapGetSize', '_LinPageLock', 'Get_VMM_Version', 'Test_Sys_VM_Handle',
            'Hook_Device_Service')
bad = calls = 0
for obj in sys.argv[1:]:
    func = '?'
    for l in subprocess.run([WDIS, obj], capture_output=True, text=True).stdout.splitlines():
        if re.match(r'^[0-9A-F]+\t+\S.*\):$', l) or re.match(r'^[0-9A-F]+\t+[A-Za-z_]\w*:$', l):
            if not re.match(r'^[0-9A-F]+\t+L\$\d+:$', l):    # function labels, not local L$n labels
                func = l.split('\t')[-1]
            continue
        if re.match(r'^[0-9A-F]+\s+CD 20\s', l):
            calls += 1
            name = re.sub(r'\(.*$', '', func).rstrip(':').split()[-1].lstrip('_')   # '__HeapFree:' -> 'HeapFree'
            if name not in [w.lstrip('_') for w in WRAPPERS]:
                print('%s: int 20h outside the VMM wrappers, in %s: %s' % (obj, func, l.strip())); bad += 1
print('vxdjmpcheck: %d VMM calls checked' % calls)
sys.exit(1 if bad else 0)
